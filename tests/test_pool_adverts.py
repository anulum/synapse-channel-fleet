# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — folding and ranking mirrored pool advertisements (F03 option A)
"""The fold keeps the latest valid advertisement, refuses conflicts and ranks with reasons."""

import json

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_merge import HubEvent

from pool_advert_support import AS_OF, advert
from synapse_fleet.pool_adverts import (
    ADVISORY_NOTICE,
    advise_pools,
    fold_pool_adverts,
    render_pool_advice,
)

NOW = AS_OF.timestamp()


def _row(peer, seq, body, **overrides):
    payload = {
        "advertiser": "OPS/owner",
        "advertiser_key_id": "owner-key",
        "hub_id": f"syn-{peer}",
        "advert": body,
    }
    payload.update(overrides)
    return HubEvent(
        hub_id=peer, seq=seq, ts=float(seq), kind=EventKind.ENTITLEMENT_ADVERT, payload=payload
    )


def test_the_latest_valid_advertisement_wins_and_bad_rows_are_reported():
    events = [
        _row("hub-a", 1, advert("gpu-a", remaining="80")),
        _row("hub-a", 2, advert("gpu-a", remaining="5")),
        _row("hub-a", 3, {"pool_alias": "gpu-a"}),
        _row("hub-a", 4, advert("gpu-b"), extra="field"),
        HubEvent(hub_id="hub-a", seq=5, ts=5.0, kind=EventKind.CHAT, payload={}),
    ]
    fold = fold_pool_adverts(reversed(events))

    [latest] = fold.adverts
    assert (latest.peer_id, latest.seq, latest.pool_alias) == ("hub-a", 2, "gpu-a")
    assert latest.advertiser == "OPS/owner" and latest.hub_id == "syn-hub-a"
    assert [(item.seq, item.reason) for item in fold.rejected] == [
        (3, "an advertisement has exactly the documented fields"),
        (4, "row has unexpected fields"),
    ]
    assert fold.conflicts == {}


def test_an_alias_two_hubs_advertise_is_conflicting_authority():
    fold = fold_pool_adverts(
        [_row("hub-a", 1, advert("gpu-a")), _row("hub-b", 1, advert("gpu-a", remaining="90"))]
    )
    assert fold.conflicts == {"gpu-a": ("hub-a", "hub-b")}
    advice = advise_pools(fold, now=NOW)
    assert advice.candidates == ()
    assert {option.peer_id for option in advice.excluded} == {"hub-a", "hub-b"}
    assert all("conflicting_authority" in option.excluded for option in advice.excluded)


def test_candidates_rank_by_expiry_then_bucket_and_others_carry_reasons():
    fold = fold_pool_adverts(
        [
            _row("hub-a", 1, advert("late", ends_at="2026-09-21T00:00:00Z", remaining="90")),
            _row("hub-a", 2, advert("soon-low", remaining="5")),
            _row("hub-b", 1, advert("soon-high", remaining="80")),
            _row("hub-b", 2, advert("empty", remaining="0")),
            _row("hub-c", 1, advert("closed", account_expires_at="2026-09-01T00:00:00Z")),
        ]
    )
    advice = advise_pools(fold, now=NOW)

    assert [(o.pool_alias, o.remaining_bucket) for o in advice.candidates] == [
        ("soon-high", ">50%"),
        ("soon-low", "<10%"),
        ("late", ">50%"),
    ]
    reasons = {(o.pool_alias, o.remaining_bucket): o.excluded for o in advice.excluded}
    assert reasons[("empty", "depleted")] == ("depleted",)
    assert reasons[("closed", "10-50%")] == ("account_unusable",)
    assert all(
        "not_current" in reasons[(alias, "unknown")]
        for alias in ("late", "soon-low", "soon-high", "empty", "closed")
    )


def test_filters_and_staleness_exclude_with_explicit_reasons():
    fold = fold_pool_adverts([_row("hub-a", 1, advert("gpu-a"))])
    advice = advise_pools(
        fold,
        now=NOW + 7_200,
        project="OTHER",
        capability="vision",
        resource_kind="cpu_time",
        unit="tokens",
        max_age_seconds=3_600,
    )
    [current] = [option for option in advice.excluded if option.remaining_bucket != "unknown"]
    assert current.stale and current.advert_age_seconds == 7_200
    assert current.excluded == (
        "stale",
        "project_not_eligible",
        "capability_missing",
        "resource_kind_mismatch",
        "unit_mismatch",
    )
    matching = advise_pools(
        fold,
        now=NOW,
        project="PROJECT",
        capability="code",
        resource_kind="gpu_time",
        unit="gpu_seconds",
    )
    assert [option.pool_alias for option in matching.candidates] == ["gpu-a"]
    assert matching.filters == {
        "max_age_seconds": 86_400.0,
        "project": "PROJECT",
        "capability": "code",
        "resource_kind": "gpu_time",
        "unit": "gpu_seconds",
    }
    with pytest.raises(ValueError, match="positive number"):
        advise_pools(fold, now=NOW, max_age_seconds=float("nan"))
    with pytest.raises(ValueError, match="positive number"):
        advise_pools(fold, now=NOW, max_age_seconds=0)


def test_the_advice_renders_and_serialises_without_private_facts():
    fold = fold_pool_adverts(
        [
            _row("hub-a", 1, advert("gpu-a")),
            _row("hub-b", 1, advert("gpu-a")),
            _row("hub-b", 2, advert("gpu-b")),
            _row("hub-b", 3, "not an advert"),
        ]
    )
    advice = advise_pools(fold, now=NOW)
    text = render_pool_advice(advice)
    document = json.loads(json.dumps(advice.to_dict()))

    assert text.startswith(f"ADVISORY: {ADVISORY_NOTICE}")
    assert "gpu-b@hub-b window" in text
    assert "conflict: alias 'gpu-a' advertised by hub-a, hub-b" in text
    assert "rejected: hub-b seq 3:" in text
    assert document["advisory"] == ADVISORY_NOTICE
    assert document["conflicts"] == {"gpu-a": ["hub-a", "hub-b"]}
    assert document["rejected"][0]["seq"] == 3
    assert document["candidates"][0]["pool_alias"] == "gpu-b"
    for private in ("account-1", "Private Label", "pool-1", "window-1", "ref:vault", "30"):
        assert private not in json.dumps(document["candidates"]), private
