# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — operator pool links and live readings beside the advertised options
"""Links are strict config; each linked pool is read once; every option says what it got."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from synapse_fleet.fleet_config import FleetConfigError, PoolLinkConfig, parse_fleet_config
from synapse_fleet.pool_adverts import PoolAdvice, PoolOption
from synapse_fleet.pool_live import (
    FOUND,
    NOT_FOUND,
    NOT_LINKED,
    UNAVAILABLE,
    LiveReadError,
    LiveReading,
    live_document,
    read_advice_live,
    render_live_lines,
)


def _document(links: object) -> dict[str, Any]:
    return {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": "state",
        "licence_file": "fleet.licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [{"id": "hub-a", "uri": "ws://127.0.0.1:8877", "interval": 1, "limit": 1}],
        "pool_links": links,
    }


def _parse(tmp_path: Path, links: object) -> tuple[PoolLinkConfig, ...]:
    raw = json.dumps(_document(links)).encode()
    return parse_fleet_config(raw, tmp_path / "fleet.json").pool_links


def test_links_parse_exactly_and_are_optional(tmp_path: Path) -> None:
    links = _parse(tmp_path, [{"peer": "hub-a", "alias": "gpu-a", "pool": "pool:a/1@x"}])
    assert links == (PoolLinkConfig("hub-a", "gpu-a", "pool:a/1@x"),)
    document = _document([])
    del document["pool_links"]
    assert parse_fleet_config(json.dumps(document).encode(), tmp_path / "f.json").pool_links == ()


_LINK = {"peer": "hub-a", "alias": "gpu-a", "pool": "pool-a"}


@pytest.mark.parametrize(
    ("links", "match"),
    [
        ({"peer": "hub-a"}, "pool_links must be a list"),
        (["gpu-a"], "pool_links entry 0 must be an object"),
        ([{"peer": "hub-a", "alias": "gpu-a"}], "missing fields: pool"),
        ([{**_LINK, "token": "s3cret"}], "forbidden inline secret fields: token"),
        ([{**_LINK, "peer": "hub-z"}], "names peer 'hub-z', which is not configured"),
        ([{**_LINK, "alias": "gpu a"}], "alias must match"),
        ([{**_LINK, "alias": "x" * 65}], "alias must match"),
        ([{**_LINK, "pool": "pool a"}], "pool must match"),
        ([{**_LINK, "pool": ""}], "pool must be a non-empty string"),
        ([_LINK, {**_LINK, "pool": "pool-b"}], "entry 1 repeats peer 'hub-a' alias 'gpu-a'"),
    ],
)
def test_links_are_refused_without_echoing_secrets(
    tmp_path: Path, links: object, match: str
) -> None:
    with pytest.raises(FleetConfigError, match=match) as refused:
        _parse(tmp_path, links)
    assert "s3cret" not in str(refused.value)


def _option(peer: str, alias: str, window: str = "w1", **extra: Any) -> PoolOption:
    return PoolOption(
        peer_id=peer,
        pool_alias=alias,
        window_ref=window,
        ends_at="2026-11-10T00:00:00Z",
        remaining_bucket=">50%",
        balance_evidence="observed",
        advert_age_seconds=1.0,
        stale=False,
        **extra,
    )


STATUS = {"headroom": "30", "bound": "50", "unit": "USD", "as_of": "2026-11-09T10:00:00Z"}


class Owners:
    """Answer reads like Core owners: found, not found, or unreachable."""

    def __init__(self) -> None:
        self.reads: list[tuple[str, str]] = []

    async def __call__(self, peer_id: str, pool_id: str) -> Mapping[str, object]:
        self.reads.append((peer_id, pool_id))
        if peer_id == "hub-down":
            raise LiveReadError("the pool owner at 'ws://x' did not answer a status read")
        if pool_id == "pool-a":
            return {"found": True, "status": STATUS}
        return {"found": False}


LINKS = (
    PoolLinkConfig("hub-a", "gpu-a", "pool-a"),
    PoolLinkConfig("hub-a", "gpu-b", "pool-z"),
    PoolLinkConfig("hub-down", "gpu-c", "pool-c"),
)


async def test_each_linked_pool_is_read_once_and_every_option_is_labelled() -> None:
    advice = PoolAdvice(
        candidates=(_option("hub-a", "gpu-a"), _option("hub-a", "gpu-a", "w2")),
        excluded=(
            _option("hub-a", "gpu-b", excluded=("stale",)),
            _option("hub-down", "gpu-c"),
            _option("hub-b", "gpu-d"),
        ),
        conflicts={},
        rejected=(),
    )
    owners = Owners()
    readings = await read_advice_live(advice, LINKS, owners)
    assert owners.reads == [("hub-a", "pool-a"), ("hub-a", "pool-z"), ("hub-down", "pool-c")]
    assert readings[("hub-a", "gpu-a")] == LiveReading(FOUND, pool_id="pool-a", status=STATUS)
    assert readings[("hub-a", "gpu-b")] == LiveReading(NOT_FOUND, pool_id="pool-z")
    down = readings[("hub-down", "gpu-c")]
    assert (down.state, down.pool_id) == (UNAVAILABLE, "pool-c")
    assert readings[("hub-b", "gpu-d")] == LiveReading(NOT_LINKED)

    document = live_document(advice, readings)
    candidates = cast("list[dict[str, Any]]", document["candidates"])
    excluded = cast("list[dict[str, Any]]", document["excluded"])
    assert [entry["live"]["state"] for entry in candidates] == [FOUND, FOUND]
    assert candidates[0]["live"]["status"]["headroom"] == "30"
    assert [entry["live"] for entry in excluded] == [
        {"state": NOT_FOUND, "pool_id": "pool-z"},
        down.to_dict(),
        {"state": NOT_LINKED},
    ]
    assert "did not answer" in str(down.reason)

    lines = render_live_lines(advice, readings)
    assert lines == [
        "live readings (advisory; nothing is reserved):",
        "  gpu-a@hub-a live: headroom 30 USD of 50 (pool pool-a, as of 2026-11-09T10:00:00Z)",
        "  gpu-b@hub-a live: no reading for pool pool-z",
        f"  gpu-c@hub-down live: unavailable ({down.reason})",
        "  gpu-d@hub-b live: not linked",
    ]


async def test_a_found_answer_without_a_status_object_is_no_reading() -> None:
    async def odd(peer_id: str, pool_id: str) -> Mapping[str, object]:
        return {"found": True, "status": "not an object"}

    advice = PoolAdvice(
        candidates=(_option("hub-a", "gpu-a"),), excluded=(), conflicts={}, rejected=()
    )
    readings = await read_advice_live(advice, LINKS[:1], odd)
    assert readings[("hub-a", "gpu-a")].state == NOT_FOUND


async def test_two_aliases_linked_to_one_pool_share_one_read() -> None:
    advice = PoolAdvice(
        candidates=(_option("hub-a", "gpu-a"), _option("hub-a", "gpu-alias")),
        excluded=(),
        conflicts={},
        rejected=(),
    )
    links = (
        PoolLinkConfig("hub-a", "gpu-a", "pool-a"),
        PoolLinkConfig("hub-a", "gpu-alias", "pool-a"),
    )
    owners = Owners()
    readings = await read_advice_live(advice, links, owners)
    assert owners.reads == [("hub-a", "pool-a")]
    assert readings[("hub-a", "gpu-a")] is readings[("hub-a", "gpu-alias")]


async def test_reservation_checks_follow_each_linked_pools_reading() -> None:
    from synapse_fleet.ops_view import FAILED, NOT_APPLICABLE, OK, UNKNOWN
    from synapse_fleet.pool_live import reservation_checks

    owners = Owners()
    links = (
        *LINKS,
        PoolLinkConfig("hub-a", "gpu-a-again", "pool-a"),
    )
    checks = await reservation_checks(links, owners)
    assert owners.reads == [("hub-a", "pool-a"), ("hub-a", "pool-z"), ("hub-down", "pool-c")]
    assert [(c.state, c.peer_id) for c in checks] == [
        (OK, "hub-a"),
        (FAILED, "hub-a"),
        (UNKNOWN, "hub-down"),
    ]
    assert checks[0].detail == "pool pool-a: headroom 30 USD"
    assert checks[0].evidence_at is not None
    assert "did not answer" in str(checks[2].detail)
    assert [(c.state, c.detail) for c in await reservation_checks((), owners)] == [
        (NOT_APPLICABLE, "no pool_links")
    ]

    async def odd_time(peer_id: str, pool_id: str) -> Mapping[str, object]:
        return {"found": True, "status": {"headroom": "1", "as_of": "yesterday"}}

    odd = await reservation_checks(LINKS[:1], odd_time)
    assert (odd[0].state, odd[0].evidence_at, odd[0].detail) == (
        OK,
        None,
        "pool pool-a: headroom 1",
    )

    async def no_time(peer_id: str, pool_id: str) -> Mapping[str, object]:
        return {"found": True, "status": {"headroom": "1", "unit": "USD"}}

    assert (await reservation_checks(LINKS[:1], no_time))[0].evidence_at is None
