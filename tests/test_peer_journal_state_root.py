# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the peer journal's state-root custody
"""Reads need the state directory; inventory reports its absence as empty."""

from __future__ import annotations

from pathlib import Path

import pytest

from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def test_reads_are_refused_while_the_state_directory_is_absent(tmp_path: Path) -> None:
    """A journal opened without creation refuses reads until its state directory exists."""
    journal = PeerJournal(tmp_path / "absent", create=False)
    with pytest.raises(JournalIntegrityError, match="Fleet state directory: path is missing"):
        journal.cursor("hub-b")
    with pytest.raises(JournalIntegrityError, match="Fleet state directory: path is missing"):
        journal.segment_state("hub-b")
    assert journal.peers() == []
    assert not (tmp_path / "absent").exists()
