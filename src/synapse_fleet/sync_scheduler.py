# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cancellation-safe bounded peer scheduler
"""Run due peers concurrently without exceeding one shared ceiling."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from typing import Generic, TypeVar

Item = TypeVar("Item")
Worker = Callable[[Item], Awaitable[None]]


class BoundedScheduler(Generic[Item]):
    """Share one concurrency ceiling across scheduler invocations.

    Parameters
    ----------
    max_concurrency : int
        Maximum workers running simultaneously.

    Raises
    ------
    ValueError
        If the ceiling is a boolean or is not a positive integer.
    """

    def __init__(self, max_concurrency: int) -> None:
        """Create the shared semaphore."""
        if (
            isinstance(max_concurrency, bool)
            or not isinstance(max_concurrency, int)
            or max_concurrency <= 0
        ):
            raise ValueError("max_concurrency must be a positive integer")
        self._max_concurrency = max_concurrency
        self._semaphore = asyncio.Semaphore(max_concurrency)

    @property
    def max_concurrency(self) -> int:
        """Return the configured worker ceiling.

        Returns
        -------
        int
            Maximum simultaneous workers.
        """
        return self._max_concurrency

    async def run(self, items: Sequence[Item], worker: Worker[Item]) -> None:
        """Run all items and cancel unfinished siblings on exit.

        Parameters
        ----------
        items : Sequence[Item]
            Due work in deterministic scheduling order.
        worker : Callable[[Item], Awaitable[None]]
            Async operation for one item.

        Raises
        ------
        BaseException
            Propagates worker failure or caller cancellation after every task
            created by this invocation has finished or acknowledged
            cancellation.
        """

        async def invoke(item: Item) -> None:
            async with self._semaphore:
                await worker(item)

        tasks = [asyncio.create_task(invoke(item)) for item in items]
        try:
            await asyncio.gather(*tasks)
        finally:
            unfinished = [task for task in tasks if not task.done()]
            for task in unfinished:
                task.cancel()
            if unfinished:
                await asyncio.gather(*unfinished, return_exceptions=True)
