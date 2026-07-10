# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded peer-journal integrity reports
"""Represent journal verification and narrowly permitted cursor recovery."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class JournalReport:
    """One peer mirror's verified recovery state.

    Parameters
    ----------
    peer_id : str
        Peer journal key.
    status : str
        Healthy, cursor-ahead, cursor-behind, or corrupt status.
    cursor : int | None
        Persisted cursor when readable.
    tail : int | None
        Last strictly decoded journal sequence when readable.
    event_count : int | None
        Number of strictly decoded events when readable.
    repairable : bool
        Whether cursor-back-to-tail repair is permitted.
    detail : str
        Bounded operator-facing explanation.
    """

    peer_id: str
    status: str
    cursor: int | None
    tail: int | None
    event_count: int | None
    repairable: bool
    detail: str

    @property
    def healthy(self) -> bool:
        """Return whether journal and cursor agree exactly.

        Returns
        -------
        bool
            True only for status healthy.
        """
        return self.status == "healthy"

    def to_dict(self) -> dict[str, object]:
        """Return a stable JSON-shaped operator report.

        Returns
        -------
        dict[str, object]
            All report fields plus the derived healthy flag.
        """
        return {
            "peer_id": self.peer_id,
            "status": self.status,
            "cursor": self.cursor,
            "tail": self.tail,
            "event_count": self.event_count,
            "healthy": self.healthy,
            "repairable": self.repairable,
            "detail": self.detail,
        }

    def render(self) -> str:
        """Render one concise operator line.

        Returns
        -------
        str
            Human-readable status with cursor, tail, and detail.
        """
        cursor = "unknown" if self.cursor is None else str(self.cursor)
        tail = "unknown" if self.tail is None else str(self.tail)
        return (
            f"{self.peer_id}: {self.status} cursor={cursor} tail={tail} "
            f"repairable={str(self.repairable).lower()} — {self.detail}"
        )
