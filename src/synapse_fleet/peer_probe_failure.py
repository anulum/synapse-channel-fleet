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

    The failure kind and the name-conflict flag are stored apart from the wrapper
    message.

    Parameters
    ----------
    message : str
        Wrapper diagnostic text; callers still emit their fixed safe messages.
    failure_kind : ProbeFailureKind, default="transport"
        Category observed before credential-bearing causes were removed.
    name_conflict : bool, default=False
        Whether the removed chain held the hub's name-conflict refusal (see
        :func:`is_name_conflict`).
    """

    def __init__(
        self,
        message: str,
        *,
        failure_kind: ProbeFailureKind = "transport",
        name_conflict: bool = False,
    ) -> None:
        super().__init__(message)
        self.failure_kind: ProbeFailureKind = failure_kind
        self.name_conflict = name_conflict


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


def is_name_conflict(error: BaseException) -> bool:
    """Return whether the hub refused the identity because another connection holds it.

    A Core hub admits one live connection per sender name. A doctor probe that
    runs beside its own sync daemon presents the same identity, so the hub
    closes whichever connection arrives second with code 4009 and the exact
    reason ``name conflict``. Nothing else counts: another close code, other
    reason text, or a missing close frame is not a name conflict.

    Parameters
    ----------
    error : BaseException
        Probe failure, including an explicitly chained Core transport cause or
        a wrapper that recorded the refusal before dropping that chain.

    Returns
    -------
    bool
        True only for a received close 4009 with reason ``name conflict``.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, PeerProbeError):
            return current.name_conflict
        if isinstance(current, ConnectionClosed):
            frame = current.rcvd
            if frame is not None and frame.code == 4009 and frame.reason == "name conflict":
                return True
        current = current.__cause__
    return False
