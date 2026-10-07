# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — retained-directory prune-plan read contract
"""Exercise real descriptor refusal without replacing an existing protected plan."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from cli_offline_runtime_support import prepare_root
from synapse_fleet import cli
from synapse_fleet.journal_atomic import atomic_replace_bytes, open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention_plan import (
    MAX_PRUNE_PLAN_FILENAMES,
    PrunePlan,
    load_prune_plan,
    load_prune_plan_at,
    write_prune_plan,
    write_prune_plan_at,
)
from synapse_fleet.journal_segments import MANIFEST_FILE_NAME
from synapse_fleet.peer_journal import PeerJournal

_FIRST = "00000000000000000001-00000000000000000001-00000000000000000001-aaaaaaaaaaaaaaaa.jsonl"
_SECOND = "00000000000000000002-00000000000000000002-00000000000000000002-bbbbbbbbbbbbbbbb.jsonl"


def test_public_prune_plan_reader_refuses_closed_directory_and_preserves_plan(
    tmp_path: Path,
) -> None:
    """A real closed descriptor yields fixed text while valid public reads retain intent."""
    directory = tmp_path / "prune-plan"
    plan = PrunePlan(
        peer_id="peer",
        source_manifest_sha256="a" * 64,
        target_manifest_sha256="b" * 64,
        filenames=(
            "00000000000000000001-00000000000000000001-00000000000000000001-aaaaaaaaaaaaaaaa.jsonl",
        ),
    )
    path = write_prune_plan(directory, plan)
    before = path.read_bytes()
    descriptor = open_owner_directory_nofollow(directory, label="owned prune-plan fixture")
    assert descriptor is not None
    assert load_prune_plan_at(descriptor) == plan
    os.close(descriptor)
    with pytest.raises(JournalIntegrityError) as refusal:
        load_prune_plan_at(descriptor)
    assert str(refusal.value) == "journal prune plan is unreadable"
    assert path.read_bytes() == before
    assert load_prune_plan(directory) == plan


@pytest.mark.parametrize(
    ("field", "value", "detail"),
    [
        (
            "filenames",
            [{"PRIVATE_FILENAME_MARKER": True}],
            "journal prune filename is not canonical",
        ),
        ("filenames", [[]], "journal prune filename is not canonical"),
        ("filenames", [None], "journal prune filename is not canonical"),
        ("filenames", [7], "journal prune filename is not canonical"),
        ("filenames", [True], "journal prune filename is not canonical"),
        ("filenames", [_FIRST, 7], "journal prune filename is not canonical"),
        ("filenames", [_FIRST, _FIRST], "journal prune filenames must be unique"),
        ("filenames", [_SECOND, _FIRST], "journal prune filenames must be in canonical order"),
        ("filenames", ["../PRIVATE_PATH_MARKER"], "journal prune filename is not canonical"),
        ("filenames", "PRIVATE_LIST_MARKER", "journal prune plan filenames must be a list"),
        ("filenames", [], "journal prune filenames must be a non-empty tuple"),
        (
            "filenames",
            [_FIRST] * (MAX_PRUNE_PLAN_FILENAMES + 1),
            f"journal prune filenames must contain at most {MAX_PRUNE_PLAN_FILENAMES} entries",
        ),
        ("version", True, "unsupported journal prune plan version"),
        ("version", 1.0, "unsupported journal prune plan version"),
        ("version", None, "unsupported journal prune plan version"),
        ("version", "PRIVATE_VERSION_MARKER", "unsupported journal prune plan version"),
        ("version", {"PRIVATE_VERSION_MARKER": True}, "unsupported journal prune plan version"),
        ("version", 2, "unsupported journal prune plan version"),
        ("peer_id", [], "journal prune plan peer_id is invalid"),
        (
            "source_manifest_sha256",
            None,
            "source manifest sha256 must be a lowercase SHA-256 digest",
        ),
        (
            "target_manifest_sha256",
            False,
            "target manifest sha256 must be a lowercase SHA-256 digest",
        ),
        (
            "target_manifest_sha256",
            "same-as-source",
            "journal prune source and target manifests must differ",
        ),
    ],
)
def test_public_prune_plan_schema_refuses_and_recovers_real_journal(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: object,
    detail: str,
) -> None:
    """Checksummed malformed intent refuses both readers and CLI without losing journal bytes."""
    state = tmp_path / "damaged-prune-intent"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    event = StoredEvent(1, 1.0, EventKind.TASK_UPDATE, {"task_id": "prune-schema-proof"})
    journal.append_events("peer", [event])
    directory = state / "journal" / "segments" / "peer"
    snapshot = journal.segment_state("peer")
    target, removed = snapshot.manifest.prune_through(snapshot.manifest.head_chain_sha256)
    manifest_bytes = (directory / MANIFEST_FILE_NAME).read_bytes()
    plan = PrunePlan.create(
        peer_id="peer",
        source_manifest=manifest_bytes,
        target_manifest=target.to_bytes(),
        filenames=tuple(record.filename for record in removed),
    )
    path = write_prune_plan(directory, plan)
    original_plan = path.read_bytes()
    durable = {
        p: p.read_bytes()
        for p in state.rglob("*")
        if p.is_file() and p != path and not p.name.endswith(".lock")
    }
    body = plan.to_dict()
    body[field] = body["source_manifest_sha256"] if value == "same-as-source" else value
    canonical = json.dumps(
        body, allow_nan=False, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    ).encode("ascii")
    damaged = json.dumps(
        {"plan": body, "sha256": hashlib.sha256(canonical).hexdigest()},
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    atomic_replace_bytes(path, damaged, label="damaged prune plan")
    descriptor = open_owner_directory_nofollow(directory, label="prune intent fixture")
    assert descriptor is not None
    try:
        readers: tuple[Callable[[], PrunePlan | None], Callable[[], PrunePlan | None]] = (
            lambda: load_prune_plan(directory),
            lambda: load_prune_plan_at(descriptor),
        )
        for read in readers:
            with pytest.raises(JournalIntegrityError) as refusal:
                read()
            assert str(refusal.value) == detail
        assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 1
        output = capsys.readouterr()
        assert output.out == ""
        assert output.err == f"error: {detail}\n"
        assert "PRIVATE_" not in output.err
        assert path.read_bytes() == damaged
        assert all(p.read_bytes() == raw for p, raw in durable.items())
        atomic_replace_bytes(path, original_plan, label="restored prune plan")
        assert load_prune_plan_at(descriptor) == plan
    finally:
        os.close(descriptor)
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 0
    recovered = capsys.readouterr()
    assert recovered.err == ""
    assert json.loads(recovered.out)[0]["healthy"] is True
    assert not path.exists()
    assert journal.read_events("peer") == [event]
    assert all(p.read_bytes() == raw for p, raw in durable.items())


@pytest.mark.parametrize(
    ("damaged", "detail", "fault"),
    [
        (b'{"plan":{},"plan":{}}', "journal prune plan repeats field 'plan'", "bytes"),
        (b'{"plan":NaN}', "journal prune plan is invalid JSON", "bytes"),
        (b"\xff", "journal prune plan is invalid JSON", "bytes"),
        (b'{"plan":', "journal prune plan is invalid JSON", "bytes"),
        (b"[]", "journal prune plan envelope fields are invalid", "bytes"),
        (b'{"plan":{},"sha256":"a"}', "journal prune plan fields are invalid", "bytes"),
        (None, "journal prune plan checksum does not match its content", "checksum"),
        (
            None,
            "journal prune plan is unreadable: journal prune plan must have exactly one link"
            + ("" if os.name == "nt" else ", found 2"),
            "link",
        ),
    ],
    ids=["duplicate", "nonfinite", "utf8", "truncated", "envelope", "body", "checksum", "link"],
)
def test_prune_intent_refusal_preserves_bytes_and_cli_recovers(
    tmp_path: Path,
    damaged: bytes | None,
    detail: str,
    fault: str,
) -> None:
    """Preserve journal contents through malformed or linked intent and registered CLI recovery.

    Parameters
    ----------
    tmp_path : Path
        Fresh owned test root.
    damaged : bytes or None
        Malformed bytes, or build the selected fault from actual durable intent.
    detail : str
        Fixed public diagnostic expected from both real entry points.
    fault : str
        Select malformed bytes, a checksum mismatch, or an actual extra hardlink.
    """
    runtime = prepare_root(tmp_path / "parser-proof")
    journal = PeerJournal(runtime.state, policy=JournalPolicy(segment_max_events=1))
    event = StoredEvent(1, 1.0, EventKind.TASK_UPDATE, {"task_id": "parser-recovery"})
    journal.append_events("peer", [event])
    directory = runtime.state / "journal" / "segments" / "peer"
    snapshot = journal.segment_state("peer")
    target, removed = snapshot.manifest.prune_through(snapshot.manifest.head_chain_sha256)
    plan = PrunePlan.create(
        peer_id="peer",
        source_manifest=(directory / MANIFEST_FILE_NAME).read_bytes(),
        target_manifest=target.to_bytes(),
        filenames=tuple(record.filename for record in removed),
    )
    path = write_prune_plan(directory, plan)
    original = path.read_bytes()
    durable = {
        leaf: leaf.read_bytes()
        for leaf in runtime.state.rglob("*")
        if leaf.is_file() and leaf != path and not leaf.name.endswith(".lock")
    }
    alias = tmp_path / "owned-prune-plan-link"
    if fault == "link":
        os.link(path, alias)
        damaged = original
        assert path.stat().st_nlink == 2 and alias.read_bytes() == original
    else:
        if fault == "checksum":
            envelope = json.loads(original)
            assert envelope["sha256"] != "0" * 64
            envelope["sha256"] = "0" * 64
            damaged = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("ascii")
        assert damaged is not None
        atomic_replace_bytes(path, damaged, label="actual malformed prune intent")
    with pytest.raises(JournalIntegrityError) as refusal:
        load_prune_plan(directory)
    assert str(refusal.value) == detail
    args = ["journal", "verify", "--state-dir", str(runtime.state), "--json"]
    denied = runtime.invoke(args, 1)
    assert denied["stdout"] == "" and denied["stderr"] == f"error: {detail}\n"
    assert path.read_bytes() == damaged
    assert all(leaf.read_bytes() == raw for leaf, raw in durable.items())
    if fault == "link":
        assert alias.read_bytes() == original and path.stat().st_nlink == 2
        alias.unlink()
        assert path.stat().st_nlink == 1
    else:
        atomic_replace_bytes(path, original, label="restored original prune intent")
    assert load_prune_plan(directory) == plan
    recovered = runtime.invoke(args, 0)
    assert recovered["stderr"] == ""
    assert json.loads(str(recovered["stdout"]))[0]["healthy"] is True
    assert not path.exists() and journal.read_events("peer") == [event]
    assert all(leaf.read_bytes() == raw for leaf, raw in durable.items())


@pytest.mark.parametrize("held_directory", [False, True], ids=["path", "descriptor"])
def test_prune_writer_never_replaces_existing_owned_intent(
    tmp_path: Path,
    held_directory: bool,
) -> None:
    """Refuse a second transaction through both public writer forms without replacing bytes.

    Parameters
    ----------
    tmp_path : Path
        Fresh directory for the retained unfinished transaction.
    held_directory : bool
        Select the public held-directory writer or public path writer.
    """
    directory = tmp_path / "unfinished-prune"
    plan = PrunePlan("peer", "a" * 64, "b" * 64, (_FIRST,))
    path = write_prune_plan(directory, plan)
    original = path.read_bytes()
    descriptor = open_owner_directory_nofollow(directory, label="retained prune writer fixture")
    assert descriptor is not None
    try:
        with pytest.raises(JournalIntegrityError, match="unfinished journal prune plan exists"):
            if held_directory:
                write_prune_plan_at(descriptor, plan)
            else:
                write_prune_plan(directory, plan)
        assert path.read_bytes() == original and load_prune_plan_at(descriptor) == plan
    finally:
        os.close(descriptor)


def test_prune_reader_does_not_create_missing_directory(tmp_path: Path) -> None:
    """Observe absent metadata without allocating a state directory or transaction.

    Parameters
    ----------
    tmp_path : Path
        Fresh test root whose child must remain absent.
    """
    missing = tmp_path / "absent-prune"
    assert load_prune_plan(missing) is None and not missing.exists()
