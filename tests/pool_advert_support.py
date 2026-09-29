# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real owner ledgers and advertisements for the pool-advice tests
"""Build real redacted advertisements with Core's builder from a private ledger."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from synapse_channel.core.entitlement_advert import build_advert

AS_OF = datetime(2026, 9, 19, 12, tzinfo=timezone.utc)
"""Evaluation time of every advertisement built here."""

_COMMON = {
    "recorded_at": "2026-09-19T11:00:00Z",
    "source": "operator:owner",
    "confidence": "operator",
}


def ledger(
    *,
    remaining: str = "30",
    ends_at: str = "2026-09-20T00:00:00Z",
    capabilities: tuple[str, ...] = ("code",),
    projects: tuple[str, ...] = ("PROJECT",),
    account_expires_at: str | None = None,
    resource_kind: str = "gpu_time",
) -> list[dict[str, object]]:
    """A private ledger: one account, one pool, one past and one current window."""
    account: dict[str, object] = {
        **_COMMON,
        "event_id": "a1",
        "kind": "account",
        "account_id": "account-1",
        "label": "Private Label",
        "status": "active",
        "credential_ref": "ref:vault/secret",
    }
    if account_expires_at is not None:
        account["expires_at"] = account_expires_at
    window: dict[str, object] = {
        **_COMMON,
        "kind": "window",
        "pool_id": "pool-1",
        "grant": "100",
        "unit": "gpu_seconds",
        "price_revision": "price-1",
    }
    return [
        account,
        {
            **_COMMON,
            "event_id": "p1",
            "kind": "pool",
            "pool_id": "pool-1",
            "account_id": "account-1",
            "unit": "gpu_seconds",
            "resource_kind": resource_kind,
            "capabilities": list(capabilities),
            "data_classes": ["internal"],
            "eligible_projects": list(projects),
        },
        {
            **window,
            "event_id": "w0",
            "window_id": "window-0",
            "starts_at": "2026-09-18T00:00:00Z",
            "ends_at": "2026-09-19T00:00:00Z",
        },
        {
            **window,
            "event_id": "w1",
            "window_id": "window-1",
            "starts_at": "2026-09-19T00:00:00Z",
            "ends_at": ends_at,
        },
        {
            **_COMMON,
            "event_id": "b1",
            "kind": "balance",
            "window_id": "window-1",
            "window_event_id": "w1",
            "source_event_id": "host-balance-1",
            "remaining": remaining,
            "observed_at": "2026-09-19T10:00:00Z",
            "source": "official:host",
            "confidence": "official",
        },
    ]


def advert(alias: str, **ledger_options: Any) -> dict[str, Any]:
    """Return Core's redacted advertisement of the ledger's pool under ``alias``."""
    return build_advert(ledger(**ledger_options), pool_id="pool-1", alias=alias, as_of=AS_OF)
