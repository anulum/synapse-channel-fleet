# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real peer recovery selection and cursor readback races
"""Exercise public recovery selection and post-repair readback on both native platforms."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import nullcontext
from pathlib import Path
from types import FrameType

import pytest

from journal_test_support import event
from synapse_fleet.journal_atomic import atomic_replace_bytes
from synapse_fleet.journal_retention_plan import prune_plan_path
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _record(state: Path, case: str, proof: dict[str, object]) -> None:
    """Save actual public recovery observations when qualification collection is enabled."""
    target = os.environ.get("FLEET_RECOVERY_RECEIPT_DIR")
    if target is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(target) / f"{case}-{identity}.json").open("x") as stream:
            json.dump({"pid": os.getpid(), "platform": os.name, **proof}, stream)


@pytest.mark.parametrize("reader", ["events", "segments"])
def test_public_nonrecovering_read_preserves_a_real_invalid_pending_plan(
    tmp_path: Path, reader: str
) -> None:
    """Nonrecovering reads refuse pending layout without parsing or mutating its plan."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    journal.seal_active("hub-b", force=True)
    plan = prune_plan_path(journal.state_dir / "journal/segments/hub-b")
    pending = b"invalid-prune-plan\n"
    atomic_replace_bytes(plan, pending, label="pending fixture plan")
    with pytest.raises(JournalIntegrityError, match="unlisted entries: prune-plan-v1.json"):
        if reader == "events":
            journal.read_events("hub-b", recover=False)
        else:
            journal.segment_state("hub-b", recover=False)
    assert plan.read_bytes() == pending
    with pytest.raises(JournalIntegrityError, match="prune plan.*invalid JSON"):
        if reader == "events":
            journal.read_events("hub-b")
        else:
            journal.segment_state("hub-b")
    assert plan.read_bytes() == pending
    plan.unlink()
    assert journal.read_events("hub-b") == [event(1)]
    assert journal.append_events("hub-b", [event(2)]) == 2
    _record(journal.state_dir, f"pending-{reader}", {"pending_preserved": True, "recovered": True})


@pytest.mark.parametrize("leased", [False, True])
def test_cursor_repair_refuses_real_postwrite_mutation_in_its_readback(
    tmp_path: Path, leased: bool
) -> None:
    """Successful cursor I/O is not reported as recovery when the real readback is inconsistent."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    cursor = journal.state_dir / "cursor/hub-b.cursor"
    active = journal.state_dir / "journal/hub-b.jsonl"
    before = active.read_bytes()
    cursor.write_bytes(b"99")
    observed: list[bytes] = []
    previous = sys.getprofile()
    assert previous is None

    def profile(frame: FrameType, kind: str, argument: object) -> None:
        """Change the actual repaired leaf after the successful public cursor write."""
        if (
            kind == "return"
            and frame.f_code.co_name in {"replace_cursor", "replace_cursor_at"}
            and frame.f_globals.get("__name__") == "synapse_fleet.journal_storage"
        ):
            sys.setprofile(None)
            observed.append(cursor.read_bytes())
            assert observed == [b"1"]
            cursor.write_bytes(b"99")

    lock = journal.writer_lock("repair-readback-owner") if leased else nullcontext()
    with lock:
        sys.setprofile(profile)
        try:
            with pytest.raises(JournalIntegrityError, match="repair did not restore consistency"):
                journal.repair_cursor("hub-b")
        finally:
            sys.setprofile(previous)
        assert observed == [b"1"]
        assert cursor.read_bytes() == b"99"
        assert active.read_bytes() == before
        repaired = journal.repair_cursor("hub-b")
        assert repaired.healthy and repaired.cursor == repaired.tail == 1
        assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    _record(
        journal.state_dir,
        f"readback-{leased}",
        {"actual_repaired_cursor": 1, "actual_raced_cursor": 99, "recovered": True},
    )
