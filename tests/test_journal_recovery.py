# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal health and retention telemetry tests
"""Derive disk, age, replay, and prunable-prefix data from verified files."""

from journal_test_support import event
from snapshot_support import assert_matches_snapshot
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_recovery import JournalReport, enrich_journal_report
from synapse_fleet.peer_journal import PeerJournal


def test_report_enrichment_uses_verified_segments_and_checkpoint_proof(tmp_path):
    journal = PeerJournal(
        tmp_path / "state",
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    journal.append_events("hub-b", [event(1)])
    checkpoint = journal.create_checkpoint(clock=lambda: 2000.0)
    journal.append_events("hub-b", [event(2)])
    state = journal.segment_state("hub-b")
    base = JournalReport(
        peer_id="hub-b",
        status="healthy",
        cursor=2,
        tail=2,
        event_count=2,
        repairable=False,
        detail="verified",
    )

    report = enrich_journal_report(base, state, checkpoint.peers["hub-b"])

    assert report.sealed_segment_count == 2
    assert report.retained_bytes == state.retained_bytes
    assert report.oldest_segment_at == 1001.0
    assert report.base_last_seq == 0
    assert report.checkpoint_cursor == 1
    assert report.replay_suffix_events == 1
    assert report.prunable_segments == 1
    assert "sealed_segments=2" in report.render()
    assert "oldest_segment_at=1001.000000" in report.render()
    assert_matches_snapshot("journal-report-recovery-detail", report.render() + "\n")
    assert report.to_dict()["retained_bytes"] == state.retained_bytes


def test_report_without_checkpoint_marks_full_raw_replay_and_no_safe_prune(tmp_path):
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1), event(2)])
    state = journal.segment_state("hub-b")
    base = JournalReport("hub-b", "healthy", 2, 2, 2, False, "verified")

    report = enrich_journal_report(base, state, None)

    assert report.checkpoint_cursor is None
    assert report.replay_suffix_events == 2
    assert report.prunable_segments == 0
    assert report.oldest_segment_at is None
