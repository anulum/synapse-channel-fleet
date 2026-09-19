# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — maintenance report types
"""Bounded, content-free findings for maintenance and recovery decisions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

FindingState = Literal["ok", "warning", "blocked", "unknown"]


@dataclass(frozen=True, slots=True)
class MaintenanceFinding:
    """One bounded diagnostic result without credentials or transcript content."""

    check: str
    state: FindingState
    reason: str
    peer_id: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        """Return the stable JSON representation of one finding."""
        return {
            "check": self.check,
            "state": self.state,
            "reason": self.reason,
            "peer_id": self.peer_id,
        }


@dataclass(frozen=True, slots=True)
class MaintenanceReport:
    """Evidence for deciding whether an operator may begin a bounded change."""

    generated_at: float
    local_id: str | None
    findings: tuple[MaintenanceFinding, ...]
    current_cursors: tuple[tuple[str, int], ...]
    replacement_valid: bool
    rollback_digest: str | None = None

    @property
    def ready_for_operator(self) -> bool:
        """Require every input to be known, valid, and currently healthy."""
        return bool(self.findings) and all(item.state == "ok" for item in self.findings)

    def to_dict(self) -> dict[str, object]:
        """Return bounded evidence without licence ids, keys, paths or payloads."""
        return {
            "schema_version": 1,
            "generated_at": self.generated_at,
            "local_id": self.local_id,
            "ready_for_operator": self.ready_for_operator,
            "replacement_valid": self.replacement_valid,
            "rollback_digest": self.rollback_digest,
            "current_cursors": {peer_id: cursor for peer_id, cursor in self.current_cursors},
            "findings": [item.to_dict() for item in self.findings],
        }
