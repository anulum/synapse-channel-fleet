# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — typed peer probe failure categories
"""Classify peer refusals from transport metadata without interpreting exception text."""

from __future__ import annotations

from typing import Literal

from websockets.exceptions import ConnectionClosed, InvalidStatus

ProbeFailureKind = Literal["authentication", "transport"]


class PeerProbeError(RuntimeError):
    """Retain a failure category when the original exception chain is discarded.

    Parameters
    ----------
    message : str
        Wrapper diagnostic text; callers still emit their fixed safe messages.
    failure_kind : ProbeFailureKind
        Category observed before credential-bearing causes were removed.
    """

    def __init__(self, message: str, *, failure_kind: ProbeFailureKind = "transport") -> None:
        """Store transport metadata independently of any wrapper message."""
        super().__init__(message)
        self.failure_kind = failure_kind


def classify_probe_failure(error: BaseException) -> ProbeFailureKind:
    """Read authenticated-refusal metadata retained by the Core transport.

    Parameters
    ----------
    error : BaseException
        Probe failure, including an explicitly chained Core transport cause.

    Returns
    -------
    ProbeFailureKind
        Authentication for HTTP 401/403 or a received 4010 close with the
        Core's exact authentication reason; transport for other probe failures.
        Close 4010
        alone also represents superseded connections and is insufficient.
        Exception messages and arbitrary peer reason text are never returned.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, PeerProbeError):
            return current.failure_kind
        if isinstance(current, ConnectionClosed):
            frame = current.rcvd
            if (
                frame is not None
                and frame.code == 4010
                and frame.reason in ("auth denied", "auth required")
            ):
                return "authentication"
        if isinstance(current, InvalidStatus) and current.response.status_code in (401, 403):
            return "authentication"
        current = current.__cause__
    return "transport"
