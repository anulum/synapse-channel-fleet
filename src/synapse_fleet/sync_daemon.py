# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable hub-to-hub sync daemon
"""The follower loop as a durable service.

Wraps the open-source read-side (``MultiHubFollower`` + an
``EventFetcher`` per peer) with what production operation needs: a
persisted per-peer mirror (survives restarts), bounded batches drained
page by page, exponential backoff on failure, and a status snapshot after
every cycle. Everything security-relevant stays in the core seams — the
optional per-poll authoriser is passed through untouched, and a failed
poll never advances the cursor (fail-closed).
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from synapse_channel.core.clock_skew import ClockSkew
from synapse_channel.core.multihub_follower import EventFetcher, MultiHubFollower
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

FetcherFactory = Callable[["PeerLink"], EventFetcher]
AsyncSleeper = Callable[[float], Awaitable[None]]


@dataclass(frozen=True)
class BackoffPolicy:
    """Exponential backoff between failed polls of one peer.

    Parameters
    ----------
    initial : float
        Delay in seconds after the first failure.
    factor : float
        Multiplier per further consecutive failure.
    maximum : float
        Upper bound on the delay.
    """

    initial: float = 1.0
    factor: float = 2.0
    maximum: float = 60.0

    def __post_init__(self) -> None:
        """Validate the policy shape.

        Raises
        ------
        ValueError
            If ``initial`` is not positive, ``factor`` < 1, or
            ``maximum`` < ``initial``.
        """
        if self.initial <= 0:
            raise ValueError("initial must be positive")
        if self.factor < 1:
            raise ValueError("factor must be >= 1")
        if self.maximum < self.initial:
            raise ValueError("maximum must be >= initial")

    def delay(self, consecutive_failures: int) -> float:
        """Return the delay for the Nth consecutive failure.

        Parameters
        ----------
        consecutive_failures : int
            Failure count, starting at 1.

        Returns
        -------
        float
            Seconds to wait before the next attempt.

        Raises
        ------
        ValueError
            If ``consecutive_failures`` < 1.
        """
        if consecutive_failures < 1:
            raise ValueError("consecutive_failures must be >= 1")
        return min(self.initial * self.factor ** (consecutive_failures - 1), self.maximum)


@dataclass(frozen=True)
class PeerLink:
    """One peer hub the daemon follows.

    Parameters
    ----------
    peer_id : str
        Peer identifier (also the journal key).
    uri : str
        Peer hub WebSocket URI (``ws://`` or ``wss://``).
    token : str | None
        Optional bearer token for the peer hub.
    batch_limit : int
        Maximum events fetched per poll page (1–10000).
    poll_interval : float
        Seconds between successful poll cycles of this peer.
    """

    peer_id: str
    uri: str
    token: str | None = None
    batch_limit: int = 500
    poll_interval: float = 5.0

    def __post_init__(self) -> None:
        """Validate the link shape.

        Raises
        ------
        ValueError
            If the URI scheme is not ``ws``/``wss``, the batch limit is
            outside 1–10000, or the interval is not positive.
        """
        if not (self.uri.startswith("ws://") or self.uri.startswith("wss://")):
            raise ValueError(f"uri must be ws:// or wss://, got {self.uri!r}")
        if not (1 <= self.batch_limit <= 10000):
            raise ValueError(f"batch_limit must be within 1-10000, got {self.batch_limit}")
        if self.poll_interval <= 0:
            raise ValueError("poll_interval must be positive")


class SyncDaemon:
    """Durable sync of one local observer against many peer hubs.

    Parameters
    ----------
    local_id : str
        Identity presented to peers.
    links : Sequence[PeerLink]
        Peers to follow; peer ids must be unique.
    journal : PeerJournal
        Persisted mirror + cursors.
    fetcher_factory : FetcherFactory
        Builds the network fetcher for one link (injected; production
        wiring lives in the CLI, tests inject fakes).
    backoff : BackoffPolicy
        Failure backoff policy.
    clock : Callable[[], float]
        Wall-clock source (UNIX seconds).

    Raises
    ------
    ValueError
        If ``links`` is empty or contains duplicate peer ids.
    """

    def __init__(
        self,
        *,
        local_id: str,
        links: Sequence[PeerLink],
        journal: PeerJournal,
        fetcher_factory: FetcherFactory,
        backoff: BackoffPolicy | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Wire the daemon; no I/O happens until replay/poll."""
        if not links:
            raise ValueError("links must not be empty")
        ids = [link.peer_id for link in links]
        if len(set(ids)) != len(ids):
            raise ValueError(f"duplicate peer ids in links: {ids}")
        self._local_id = local_id
        self._links = list(links)
        self._journal = journal
        self._fetcher_factory = fetcher_factory
        self._backoff = backoff or BackoffPolicy()
        self._clock = clock
        self._follower = MultiHubFollower()
        self._fetchers: dict[str, EventFetcher] = {}
        self._states: dict[str, PeerSyncStatus] = {
            link.peer_id: PeerSyncStatus(peer_id=link.peer_id, cursor=journal.cursor(link.peer_id))
            for link in links
        }

    async def replay(self) -> None:
        """Seed the in-memory follower from the persisted mirror.

        Runs once at startup: every journaled event is folded through the
        follower so its cursors equal the mirror and network polling
        resumes exactly past it.
        """
        for link in self._links:
            events = self._journal.read_events(link.peer_id)
            if not events:
                continue

            async def replay_fetch(
                after_seq: int, _events: list[StoredEvent] = events
            ) -> list[StoredEvent]:
                return [event for event in _events if event.seq > after_seq]

            await self._follower.poll(link.peer_id, replay_fetch)

    def _journaling_fetcher(self, link: PeerLink) -> tuple[EventFetcher, dict[str, int]]:
        """Wrap the link's fetcher so every fetched page is mirrored first.

        Parameters
        ----------
        link : PeerLink
            Link whose fetcher to wrap.

        Returns
        -------
        tuple[EventFetcher, dict[str, int]]
            The wrapped fetcher and a mutable cell reporting the size of
            the last fetched page (drives the drain loop).
        """
        if link.peer_id not in self._fetchers:
            self._fetchers[link.peer_id] = self._fetcher_factory(link)
        inner = self._fetchers[link.peer_id]
        page: dict[str, int] = {"size": 0}

        async def fetch(after_seq: int) -> Sequence[StoredEvent]:
            events = list(await inner(after_seq))
            page["size"] = len(events)
            fresh = [e for e in events if e.seq > self._journal.cursor(link.peer_id)]
            if fresh:
                self._journal.append_events(link.peer_id, fresh)
            return events

        return fetch, page

    def _peer_clock_skew_seconds(self, peer_id: str) -> float | None:
        """Return the peer's last observed clock skew, if the transport measured one.

        The core network fetcher records ``last_clock_skew`` from the peer's
        welcome timestamp on every connection; injected test fetchers may not
        carry the attribute, and a peer that advertises no usable timestamp
        leaves it ``None`` — both read as unmeasured.
        """
        skew = getattr(self._fetchers.get(peer_id), "last_clock_skew", None)
        return skew.seconds if isinstance(skew, ClockSkew) else None

    async def sync_peer(self, link: PeerLink) -> int:
        """Drain one peer: poll page by page until a short page returns.

        Parameters
        ----------
        link : PeerLink
            Peer to synchronise.

        Returns
        -------
        int
            Events mirrored during this drain.

        Raises
        ------
        Exception
            Whatever the transport raises; the caller records the failure
            and the persisted cursor stays where the last full page left
            it (fail-closed).
        """
        fetch, page = self._journaling_fetcher(link)
        before = self._journal.cursor(link.peer_id)
        while True:
            await self._follower.poll(link.peer_id, fetch)
            if page["size"] < link.batch_limit:
                break
        return self._journal.cursor(link.peer_id) - before

    async def run_cycle(self) -> SyncStatus:
        """Synchronise every due peer once and return the snapshot.

        Returns
        -------
        SyncStatus
            Snapshot after the cycle (also the return of
            :meth:`status`).
        """
        now = self._clock()
        for link in self._links:
            state = self._states[link.peer_id]
            if state.next_attempt_at is not None and now < state.next_attempt_at:
                continue
            try:
                await self.sync_peer(link)
            except Exception as exc:
                failures = state.consecutive_failures + 1
                self._states[link.peer_id] = PeerSyncStatus(
                    peer_id=link.peer_id,
                    cursor=self._journal.cursor(link.peer_id),
                    last_success_at=state.last_success_at,
                    consecutive_failures=failures,
                    last_error=f"{type(exc).__name__}: {exc}"[:200],
                    next_attempt_at=self._clock() + self._backoff.delay(failures),
                    clock_skew_seconds=state.clock_skew_seconds,
                )
            else:
                self._states[link.peer_id] = PeerSyncStatus(
                    peer_id=link.peer_id,
                    cursor=self._journal.cursor(link.peer_id),
                    last_success_at=self._clock(),
                    consecutive_failures=0,
                    last_error=None,
                    next_attempt_at=None,
                    clock_skew_seconds=self._peer_clock_skew_seconds(link.peer_id),
                )
        return self.status()

    def status(self) -> SyncStatus:
        """Return the current snapshot.

        Returns
        -------
        SyncStatus
            Per-peer sync states in link order.
        """
        return SyncStatus(
            local_id=self._local_id,
            written_at=self._clock(),
            peers=[self._states[link.peer_id] for link in self._links],
        )

    async def run(
        self,
        *,
        state_dir: str,
        stop: Callable[[], bool],
        sleeper: AsyncSleeper,
    ) -> None:
        """Run cycles until ``stop()`` is true, persisting status each time.

        Parameters
        ----------
        state_dir : str
            Where the status snapshot is written.
        stop : Callable[[], bool]
            Polled between cycles; ``True`` ends the loop.
        sleeper : AsyncSleeper
            Awaited with the shortest link interval between cycles
            (injected so tests drive time).

        Raises
        ------
        JournalIntegrityError
            If another live writer owns the state directory or replay finds
            corrupt or cursor-mismatched journal state.
        """
        with self._journal.writer_lock(self._local_id):
            await self.replay()
            interval = min(link.poll_interval for link in self._links)
            while True:
                snapshot = await self.run_cycle()
                write_status(state_dir, snapshot)
                if stop():
                    return
                await sleeper(interval)
