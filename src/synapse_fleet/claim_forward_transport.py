# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — per-peer credential claim transport
"""Bind Core claim forwarding to one just-in-time per-peer credential."""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field

from synapse_channel.federation_api.claims import (
    DEFAULT_FORWARD_TIMEOUT,
    ClaimForwardError,
    ClaimForwardRequest,
    ClaimForwardResult,
    forward_claim,
)

from synapse_fleet.federation_trust import FleetTrustError
from synapse_fleet.token_source import TokenSource, no_token_material, redact_secret

CoreForward = Callable[..., Awaitable[ClaimForwardResult]]


def _contains_secret(value: object, secret: str) -> bool:
    """Return whether nested owner-controlled verdict data reflects a token."""
    stack = [value]
    visited: set[int] = set()
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if secret in current:
                return True
            continue
        if isinstance(current, Mapping):
            marker = id(current)
            if marker in visited:
                continue
            visited.add(marker)
            for key, item in current.items():
                stack.extend((key, item))
            continue
        if isinstance(current, Sequence) and not isinstance(current, (bytes, bytearray)):
            marker = id(current)
            if marker in visited:
                continue
            visited.add(marker)
            stack.extend(current)
    return False


@dataclass(frozen=True)
class PeerClaimTransport:
    """Forward to one owner using its current file-backed bearer.

    Attributes
    ----------
    peer_id : str
        Configured owner hub id used only in bounded diagnostics.
    uri : str
        Owner WebSocket URI.
    local_id : str
        Fleet/edge identity presented to the owner.
    token_source : TokenSource | None, default=field(default=None, repr=False, compare=False)
        Just-in-time owner credential; ``None`` for an open owner.
    timeout : float, default=DEFAULT_FORWARD_TIMEOUT
        Per-attempt Core transport timeout.
    core_forward : CoreForward, default=field(default=forward_claim, repr=False, compare=False)
        Core wire transport, injected for focused tests.
    """

    peer_id: str
    uri: str
    local_id: str
    token_source: TokenSource | None = field(default=None, repr=False, compare=False)
    timeout: float = DEFAULT_FORWARD_TIMEOUT
    core_forward: CoreForward = field(default=forward_claim, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate the timeout without boolean/non-finite coercion."""
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (int, float))
            or not math.isfinite(self.timeout)
            or self.timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number")

    async def __call__(self, request: ClaimForwardRequest) -> ClaimForwardResult:
        """Read the current token and execute one Core forward attempt.

        Parameters
        ----------
        request : ClaimForwardRequest
            Exact request snapshot supplied by the resilient forwarder.

        Returns
        -------
        ClaimForwardResult
            Owner verdict decoded by Core.

        Raises
        ------
        TokenSourceError
            If the configured token source is unavailable or unsafe.
        FleetTrustError
            If the configured peer trust or federation policy denies the peer.
        ClaimForwardError
            Cause/context-free, with any reflected token text redacted.
        """
        material = (
            self.token_source.read() if self.token_source is not None else no_token_material()
        )
        safe_failure: ClaimForwardError | None = None
        try:
            result = await self.core_forward(
                request,
                uri=self.uri,
                local_id=self.local_id,
                token=material.value,
                timeout=self.timeout,
            )
            if material.value is not None and _contains_secret(
                (
                    result.task_id,
                    result.namespace,
                    result.owner_hub_id,
                    result.detail,
                    result.grant,
                ),
                material.value,
            ):
                raise ClaimForwardError("owner verdict reflected <redacted> credential data")
            return result
        except FleetTrustError:
            raise
        except ClaimForwardError as exc:
            if material.value is None:
                raise
            safe_failure = ClaimForwardError(redact_secret(str(exc), material.value))
        except Exception as exc:
            message = redact_secret(str(exc), material.value)
            safe_failure = ClaimForwardError(f"{type(exc).__name__}: {message}")
        raise safe_failure
