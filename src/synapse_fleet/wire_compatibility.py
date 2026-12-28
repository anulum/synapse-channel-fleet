# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — observed Core wire compatibility
"""Carry Core's negotiated wire result into Fleet operator surfaces."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from synapse_channel.federation_api.protocol import (
    ProtocolNegotiation,
)

MAX_WIRE_WARNING_CHARS = 200
"""Maximum retained operator warning length from a peer negotiation."""


def _version(value: object, label: str, *, optional: bool = False) -> int | None:
    """Return one wire version: a non-boolean integer from one upwards."""
    if optional and value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")
    if value < 1:
        raise ValueError(f"{label} must be at least 1")
    return value


@dataclass(frozen=True)
class WireCompatibility:
    """One successful Core wire negotiation with observation time.

    Attributes
    ----------
    local_version : int
        Wire version spoken by the local Core process.
    peer_version : int | None
        Version advertised by the peer; ``None`` is Core's legacy/absent case.
    effective_version : int
        Effective version selected by Core's negotiate-down policy.
    warning : str | None
        Bounded Core warning for legacy, older, or newer peers.
    observed_at : float
        UNIX time of the successful Fleet poll or doctor probe.
    """

    local_version: int
    peer_version: int | None
    effective_version: int
    warning: str | None
    observed_at: float

    def __post_init__(self) -> None:
        """Validate field types and bound the retained warning."""
        _version(self.local_version, "local_version")
        _version(self.peer_version, "peer_version", optional=True)
        _version(self.effective_version, "effective_version")
        if self.warning is not None and not isinstance(self.warning, str):
            raise ValueError("warning must be a string or None")
        if (
            isinstance(self.observed_at, bool)
            or not isinstance(self.observed_at, (int, float))
            or not math.isfinite(self.observed_at)
        ):
            raise ValueError("observed_at must be finite")
        if self.warning is not None:
            object.__setattr__(self, "warning", self.warning[:MAX_WIRE_WARNING_CHARS])
        object.__setattr__(self, "observed_at", float(self.observed_at))

    def to_dict(self) -> dict[str, object]:
        """Return the additive JSON status object.

        Returns
        -------
        dict[str, object]
            Negotiated versions, bounded warning, and observation timestamp.
        """
        return {
            "local_version": self.local_version,
            "peer_version": self.peer_version,
            "effective_version": self.effective_version,
            "warning": self.warning,
            "observed_at": self.observed_at,
        }

    def age_seconds(self, now: float) -> float:
        """Return non-negative observation age at ``now``.

        Parameters
        ----------
        now : float
            UNIX time against which to measure freshness.

        Returns
        -------
        float
            Seconds since observation, clamped to zero after a backward clock
            adjustment.

        Raises
        ------
        ValueError
            If ``now`` is boolean, non-numeric, or non-finite.
        """
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("wire compatibility age clock must be finite")
        return max(0.0, float(now) - self.observed_at)


def capture_wire_compatibility(fetcher: object, observed_at: float) -> WireCompatibility | None:
    """Copy a valid Core fetcher's last protocol negotiation.

    Parameters
    ----------
    fetcher : object
        Core event fetcher or a wrapper exposing ``last_protocol_negotiation``.
    observed_at : float
        Successful observation time.

    Returns
    -------
    WireCompatibility | None
        Copied result, or ``None`` when the fetcher exposes no valid Core result.
    """
    negotiation = getattr(fetcher, "last_protocol_negotiation", None)
    if not isinstance(negotiation, ProtocolNegotiation):
        return None
    try:
        return WireCompatibility(
            local_version=negotiation.local_version,
            peer_version=negotiation.peer_version,
            effective_version=negotiation.effective_version,
            warning=negotiation.warning,
            observed_at=observed_at,
        )
    except ValueError:
        return None


def capture_or_retain_wire_compatibility(
    fetcher: object,
    observed_at: float,
    previous: WireCompatibility | None,
) -> WireCompatibility | None:
    """Prefer a valid current negotiation and otherwise retain the prior one.

    Parameters
    ----------
    fetcher : object
        Core event fetcher or wrapper inspected after a successful operation.
    observed_at : float
        Successful operation time for a current negotiation.
    previous : WireCompatibility | None
        Last valid observation to preserve when the fetcher exposes none.

    Returns
    -------
    WireCompatibility | None
        Current valid observation, retained prior observation, or ``None``.
    """
    current = capture_wire_compatibility(fetcher, observed_at)
    return current if current is not None else previous


def parse_wire_compatibility(value: object) -> WireCompatibility | None:
    """Decode an optional compatibility object from status JSON.

    Parameters
    ----------
    value : object
        Candidate nested status value. Missing and malformed legacy values are
        treated as unobserved.

    Returns
    -------
    WireCompatibility | None
        Valid decoded observation, or ``None`` without one.
    """
    if not isinstance(value, Mapping):
        return None
    fields = cast("Mapping[str, object]", value)
    local_version = fields.get("local_version")
    peer_version = fields.get("peer_version")
    effective_version = fields.get("effective_version")
    warning = fields.get("warning")
    observed_at = fields.get("observed_at")
    if isinstance(local_version, bool) or not isinstance(local_version, int):
        return None
    if peer_version is not None and (
        isinstance(peer_version, bool) or not isinstance(peer_version, int)
    ):
        return None
    if isinstance(effective_version, bool) or not isinstance(effective_version, int):
        return None
    if warning is not None and not isinstance(warning, str):
        return None
    if isinstance(observed_at, bool) or not isinstance(observed_at, (int, float)):
        return None
    try:
        return WireCompatibility(
            local_version=local_version,
            peer_version=peer_version,
            effective_version=effective_version,
            warning=warning,
            observed_at=observed_at,
        )
    except ValueError:
        return None


def recorded_wire_compatibilities(
    snapshot: dict[str, object] | None,
) -> dict[str, WireCompatibility]:
    """Extract valid per-peer negotiations from daemon status JSON.

    Parameters
    ----------
    snapshot : dict[str, object] | None
        Decoded status snapshot from an old or current Fleet daemon.

    Returns
    -------
    dict[str, WireCompatibility]
        Valid observations keyed by peer identifier. Malformed and legacy
        entries are ignored.
    """
    if snapshot is None:
        return {}
    peers = snapshot.get("peers")
    if not isinstance(peers, list):
        return {}
    recorded: dict[str, WireCompatibility] = {}
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        peer_id = peer.get("peer_id")
        wire_compatibility = parse_wire_compatibility(peer.get("wire_compatibility"))
        if isinstance(peer_id, str) and wire_compatibility is not None:
            recorded[peer_id] = wire_compatibility
    return recorded


def wire_compatibility_warnings(value: WireCompatibility | None) -> tuple[str, ...]:
    """Return the operator warning emitted for one compatibility observation.

    Parameters
    ----------
    value : WireCompatibility | None
        Observation whose bounded Core warning may need attention.

    Returns
    -------
    tuple[str, ...]
        Empty for matching or absent observations; otherwise one prefixed
        warning suitable for status and doctor surfaces.
    """
    if value is None or value.warning is None:
        return ()
    return (f"wire compatibility: {value.warning}",)


def render_wire_compatibility(value: WireCompatibility | None, *, now: float) -> str:
    """Render a compact version and freshness label for terminal status.

    Parameters
    ----------
    value : WireCompatibility | None
        Observation to render.
    now : float
        UNIX time used to derive the displayed age.

    Returns
    -------
    str
        Leading-space-prefixed label, or an empty string without an
        observation.
    """
    if value is None:
        return ""
    peer = "legacy" if value.peer_version is None else str(value.peer_version)
    return (
        f" wire=local:{value.local_version}/peer:{peer}/effective:{value.effective_version}"
        f" age={value.age_seconds(now):.0f}s"
    )
