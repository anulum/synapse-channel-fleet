# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — partition-bounded grant cache and daemon invalidation tests
"""Prove default partition TTL bound, observed-event invalidation, and daemon wiring."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from synapse_channel.federation_api.claims import (
    ClaimForwardRequest,
    ClaimForwardResult,
)
from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    EventFetcher,
)

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.claim_forward_cache import (
    DEFAULT_MAX_GRANT_TTL,
    LeaseGrantCache,
    extract_grant_invalidations,
)
from synapse_fleet.claim_forward_protocol import ClaimForwardProtocolError, fingerprint_request
from synapse_fleet.claim_forwarding import ResilientClaimForwarder
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon


def _request(
    task_id: str = "t1",
    claimant: str = "alice",
    namespace: str = "PROJ",
    note: str = "x",
) -> ClaimForwardRequest:
    return ClaimForwardRequest(
        namespace=namespace,
        claimant=claimant,
        task_id=task_id,
        claim={"task_id": task_id, "note": note},
    )


def _grant(
    request: ClaimForwardRequest,
    *,
    owner_hub_id: str = "hub-b",
    expiry: float = 1600.0,
) -> ClaimForwardResult:
    return ClaimForwardResult(
        granted=True,
        task_id=request.task_id,
        namespace=request.namespace,
        owner_hub_id=owner_hub_id,
        detail="granted",
        grant={
            "task_id": request.task_id,
            "owner": request.claimant,
            "lease_expires_at": expiry,
        },
    )


def test_default_grant_cache_ttl_bounds_unnotified_partition_window() -> None:
    clock = [1000.0]
    cache = LeaseGrantCache(clock=lambda: clock[0])
    assert cache.max_ttl == DEFAULT_MAX_GRANT_TTL == 15.0

    fp = fingerprint_request(_request())
    cache.put(fp, _grant(fp.request, expiry=1600.0))

    clock[0] = 1014.9
    assert cache.get(fp) is not None
    clock[0] = 1015.0
    assert cache.get(fp) is None


def test_cache_invalidate_owner_and_observed_events_scope_precisely() -> None:
    cache = LeaseGrantCache(clock=lambda: 1000.0)
    fp_b_t1 = fingerprint_request(_request(task_id="t1", claimant="alice", namespace="PROJ"))
    fp_b_t2 = fingerprint_request(_request(task_id="t2", claimant="alice", namespace="PROJ"))
    fp_b_other_ns = fingerprint_request(_request(task_id="t1", claimant="alice", namespace="OTHER"))
    fp_c_t1 = fingerprint_request(_request(task_id="t1", claimant="alice", namespace="PROJ"))
    fp_c_t3 = fingerprint_request(_request(task_id="t3", claimant="alice", namespace="PROJ"))

    cache.put(fp_b_t1, _grant(fp_b_t1.request, owner_hub_id="hub-b", expiry=1500.0))
    cache.put(fp_b_t2, _grant(fp_b_t2.request, owner_hub_id="hub-b", expiry=1500.0))
    cache.put(fp_b_other_ns, _grant(fp_b_other_ns.request, owner_hub_id="hub-b", expiry=1500.0))
    cache.put(fp_c_t3, _grant(fp_c_t3.request, owner_hub_id="hub-c", expiry=1500.0))

    # Non-claim events and events without task_id are ignored
    ignored = (
        HubEvent("hub-b", 1, 1001.0, EventKind.LEDGER_PROGRESS, {"task_id": "t1"}),
        HubEvent("hub-b", 2, 1001.0, EventKind.RELEASE, {"task_id": "   "}),
        HubEvent("hub-b", 3, 1001.0, EventKind.RELEASE, {}),
    )
    assert extract_grant_invalidations(ignored) == ()
    assert cache.invalidate_for_events(ignored) == 0

    # Same-owner claim with equal or longer lease keeps cached entry
    same_owner_extend = (
        HubEvent(
            "hub-b",
            4,
            1002.0,
            EventKind.CLAIM,
            {"task_id": "t1", "namespace": "PROJ", "owner": "alice", "lease_expires_at": 1600.0},
        ),
        HubEvent(
            "hub-b",
            5,
            1002.0,
            EventKind.TASK_UPDATE,
            {"task_id": "t1", "namespace": "PROJ", "owner": "alice", "lease_expires_at": True},
        ),
    )
    assert cache.invalidate_for_events(same_owner_extend) == 0
    assert cache.get(fp_b_t1) is not None

    # Same-owner claim with shortened lease evicts stale longer-lease cache entry
    shortened = (
        HubEvent(
            "hub-b",
            6,
            1003.0,
            EventKind.CLAIM,
            {"task_id": "t1", "namespace": "PROJ", "owner": "alice", "lease_expires_at": 1200.0},
        ),
    )
    assert cache.invalidate_for_events(shortened) == 1
    assert cache.get(fp_b_t1) is None
    assert cache.get(fp_b_other_ns) is not None

    # Re-insert fp_b_t1 and test superseding claim by Bob
    cache.put(fp_b_t1, _grant(fp_b_t1.request, owner_hub_id="hub-b", expiry=1500.0))
    superseded = (
        HubEvent(
            "hub-b",
            7,
            1004.0,
            EventKind.CLAIM,
            {"task_id": "t1", "project": "PROJ", "owner": "bob"},
        ),
    )
    assert cache.invalidate_for_events(superseded) == 1
    assert cache.get(fp_b_t1) is None
    assert cache.get(fp_b_other_ns) is not None

    # Release without namespace matches fail-safely across namespaces on that owner hub only
    cache.put(fp_b_t1, _grant(fp_b_t1.request, owner_hub_id="hub-b", expiry=1500.0))
    cache.put(fp_c_t1, _grant(fp_c_t1.request, owner_hub_id="hub-c", expiry=1500.0))
    # fp_c_t1 shares fp_b_t1's digest and replaced it with hub-c; seed distinct task t2 for hub-b.
    cache.put(fp_b_t2, _grant(fp_b_t2.request, owner_hub_id="hub-b", expiry=1500.0))
    assert (
        cache.invalidate_for_events(
            (HubEvent("hub-b", 8, 1005.0, EventKind.HANDOFF, {"task_id": "t2"}),)
        )
        == 1
    )
    assert cache.get(fp_b_t2) is None

    # Release on hub-b evicts remaining hub-b t1 (fp_b_other_ns) without touching hub-c
    assert (
        cache.invalidate_for_events(
            (HubEvent("hub-b", 9, 1006.0, EventKind.RELEASE, {"task_id": "t1"}),)
        )
        == 1
    )
    assert cache.get(fp_b_other_ns) is None
    assert cache.get(fp_c_t3) is not None

    # invalidate_owner clears hub-c entries only
    cache.put(fp_b_t2, _grant(fp_b_t2.request, owner_hub_id="hub-b", expiry=1500.0))
    assert cache.invalidate_owner("hub-c") == 2
    assert cache.get(fp_c_t3) is None
    assert cache.get(fp_b_t2) is not None


async def test_forwarder_invalidate_owner_and_observe_events_fence_pending_flights() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    async def delayed(req: ClaimForwardRequest) -> ClaimForwardResult:
        entered.set()
        await release.wait()
        return _grant(req, owner_hub_id="hub-b")

    fwd = ResilientClaimForwarder(
        forward=delayed,
        expected_owner_hub_id="hub-b",
        cache=LeaseGrantCache(clock=lambda: 1000.0),
    )

    # 1. invalidate_owner for unrelated owner does NOT fence hub-b flight; repeat call is idempotent
    task_a = asyncio.create_task(fwd.forward_claim(_request(task_id="t1")))
    await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)
    assert fwd.invalidate_owner("hub-other") == 0
    assert fwd.invalidate_owner("hub-b") == 0
    assert fwd.invalidate_owner("hub-b") == 0
    release.set()
    with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
        await asyncio.wait_for(task_a, 1.0)
    assert fwd.cache_size == 0

    # 2. observe_events fences matching pending flight and ignores unrelated ones
    entered.clear()
    release.clear()
    task_b = asyncio.create_task(fwd.forward_claim(_request(task_id="t2", namespace="PROJ")))
    await asyncio.wait_for(entered.wait(), HANG_GUARD_SECONDS)

    unrelated_events = (
        HubEvent("hub-other", 1, 1001.0, EventKind.RELEASE, {"task_id": "t2"}),
        HubEvent("hub-b", 2, 1001.0, EventKind.RELEASE, {"task_id": "other-task"}),
        HubEvent("hub-b", 3, 1001.0, EventKind.RELEASE, {"task_id": "t2", "namespace": "OTHER"}),
        HubEvent("hub-b", 4, 1001.0, EventKind.CLAIM, {"task_id": "t2", "owner": "alice"}),
    )
    assert fwd.observe_events(unrelated_events) == 0
    assert fwd.inflight_size == 1

    # Superseding claim by bob fences alice's pending flight; repeat event is idempotent!
    supersede = (HubEvent("hub-b", 5, 1002.0, EventKind.CLAIM, {"task_id": "t2", "owner": "bob"}),)
    assert fwd.observe_events(supersede) == 0
    assert fwd.observe_events(supersede) == 0
    assert fwd.inflight_size == 0
    release.set()
    with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
        await asyncio.wait_for(task_b, 1.0)


async def test_sync_daemon_automatically_invalidates_forwarders_on_release_and_partition(
    tmp_path: Path,
) -> None:
    calls_b = 0
    calls_c = 0

    async def forward_b(req: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls_b
        calls_b += 1
        return _grant(req, owner_hub_id="hub-b", expiry=1500.0)

    async def forward_c(req: ClaimForwardRequest) -> ClaimForwardResult:
        nonlocal calls_c
        calls_c += 1
        return _grant(req, owner_hub_id="hub-c", expiry=1500.0)

    fwd_b = ResilientClaimForwarder(
        forward=forward_b,
        expected_owner_hub_id="hub-b",
        cache=LeaseGrantCache(max_ttl=300.0, clock=lambda: 1000.0),
    )
    fwd_c = ResilientClaimForwarder(
        forward=forward_c,
        expected_owner_hub_id="hub-c",
        cache=LeaseGrantCache(max_ttl=300.0, clock=lambda: 1000.0),
    )

    # Seed both forwarder caches
    await fwd_b.forward_claim(_request(task_id="t1"))
    await fwd_c.forward_claim(_request(task_id="t1"))
    assert calls_b == 1 and calls_c == 1
    assert fwd_b.cache_size == 1 and fwd_c.cache_size == 1

    peer_batches: dict[str, list[list[StoredEvent] | Exception]] = {
        "hub-b": [
            [StoredEvent(seq=1, ts=1001.0, kind=EventKind.RELEASE, payload={"task_id": "t1"})],
            ConnectionError("network partition to hub-b"),
        ],
        "hub-c": [
            [],
            [],
        ],
    }

    def fetcher_factory(link: PeerLink) -> EventFetcher:
        async def fetch(_after_seq: int) -> list[StoredEvent]:
            nxt = peer_batches[link.peer_id].pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        return fetch

    now = [1000.0]
    daemon = SyncDaemon(
        local_id="hub-edge",
        links=[
            PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9001", poll_interval=1.0),
            PeerLink(peer_id="hub-c", uri="ws://127.0.0.1:9002", poll_interval=1.0),
        ],
        journal=PeerJournal(tmp_path / "state"),
        fetcher_factory=fetcher_factory,
        backoff=BackoffPolicy(initial=1.0, factor=2.0, maximum=10.0),
        clock=lambda: now[0],
        elapsed_clock=lambda: now[0],
        claim_forwarders=(fwd_b, fwd_c),
    )

    # Cycle 1: hub-b emits RELEASE for t1 -> fwd_b automatically evicted, fwd_c untouched!
    await daemon.run_cycle()
    assert fwd_b.cache_size == 0
    assert fwd_c.cache_size == 1

    # Re-populate fwd_b cache, then advance clock so cycle 2 hits partition on hub-b
    await fwd_b.forward_claim(_request(task_id="t1"))
    assert calls_b == 2 and fwd_b.cache_size == 1

    now[0] = 1002.0
    status = await daemon.run_cycle()
    hub_b_status = next(p for p in status.peers if p.peer_id == "hub-b")
    assert hub_b_status.consecutive_failures == 1
    assert fwd_b.cache_size == 0, "partition on hub-b must immediately evict hub-b grants"
    assert fwd_c.cache_size == 1, "healthy hub-c grants must remain cached"


def test_a_lease_beyond_a_float_still_invalidates_the_grant() -> None:
    """A claim of a peer counts although its lease end is a number that no float can hold."""
    payload = {"task_id": "t1", "owner": "bob", "lease_expires_at": 10**400}
    (directive,) = extract_grant_invalidations(
        [HubEvent("hub-b", 1, 1.0, EventKind.CLAIM, payload)]
    )
    assert (directive.task_id, directive.exclude_claimant) == ("t1", "bob")
    assert directive.max_lease_expires_at is None
