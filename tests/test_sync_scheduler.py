# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded scheduler tests
"""Prove shared concurrency and cancellation cleanup."""

import asyncio

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.sync_scheduler import BoundedScheduler


@pytest.mark.parametrize("value", [0, -1, True])
def test_invalid_concurrency_is_rejected(value):
    with pytest.raises(ValueError, match="max_concurrency"):
        BoundedScheduler(value)


async def test_scheduler_never_exceeds_its_shared_ceiling():
    scheduler = BoundedScheduler[int](2)
    active = 0
    peak = 0

    async def worker(_item):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1

    await asyncio.gather(
        scheduler.run([1, 2, 3], worker),
        scheduler.run([4, 5, 6], worker),
    )

    assert scheduler.max_concurrency == 2
    assert peak == 2
    assert active == 0


async def test_cancelling_a_run_cleans_up_active_workers():
    scheduler = BoundedScheduler[int](2)
    entered = asyncio.Event()
    active: set[int] = set()

    async def worker(item):
        active.add(item)
        if len(active) == 2:
            entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            active.remove(item)

    task = asyncio.create_task(scheduler.run([1, 2, 3, 4], worker))
    await asyncio.wait_for(entered.wait(), timeout=HANG_GUARD_SECONDS)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert active == set()


async def test_worker_failure_cancels_an_unfinished_sibling():
    scheduler = BoundedScheduler[str](2)
    sibling_cleaned = asyncio.Event()

    async def worker(item):
        if item == "failed":
            await asyncio.sleep(0)
            raise RuntimeError("worker failed")
        try:
            await asyncio.Event().wait()
        finally:
            sibling_cleaned.set()

    with pytest.raises(RuntimeError, match="worker failed"):
        await scheduler.run(["waiting", "failed"], worker)

    assert sibling_cleaned.is_set()


async def test_empty_schedule_returns_without_worker_calls():
    scheduler = BoundedScheduler[int](1)
    called = False

    async def worker(_item):
        nonlocal called
        called = True

    await scheduler.run([], worker)

    assert called is False
