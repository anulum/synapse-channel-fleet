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
page by page, independent due times, bounded concurrent workers,
exponential backoff on failure, and a status snapshot after every cycle.
Everything security-relevant stays in the core seams — the optional per-poll
authoriser is passed through untouched, and a failed poll never advances the
cursor (fail-closed).

A drain counts as a successful poll only when at least one page completed. A
short or empty page is success; a page-, event- or time-bounded drain that
completed pages is a resumable partial success. A drain whose wall-time budget
expired before the first page completed is a failure: the peer never answered,
so ``last_success_at`` is preserved, ``consecutive_failures`` grows and the
peer enters backoff exactly like a transport error.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field, replace

from synapse_channel.federation_api.models import (
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    ClockSkew,
    EventFetcher,
)

from synapse_fleet.claim_forwarding import ResilientClaimForwarder
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.peer_drain import DrainBudget, PeerDrainResult, drain_peer
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_scheduler import BoundedScheduler
from synapse_fleet.sync_status import (
    PeerSyncStatus,
    SyncStatus,
    read_status,
    read_status_at,
    write_status_at,
)
from synapse_fleet.systemd_notify import sd_notify, watchdog_interval_seconds
from synapse_fleet.token_source import TokenSource
from synapse_fleet.wire_compatibility import (
    capture_or_retain_wire_compatibility,
    parse_wire_compatibility,
)

FetcherFactory = Callable[["PeerLink"], EventFetcher]
AsyncSleeper = Callable[[float], Awaitable[None]]


@dataclass(frozen=True)
class BackoffPolicy:
    """Exponential backoff between failed polls of one peer.

    Attributes
    ----------
    initial : float, default=1.0
        Delay in seconds after the first failure.
    factor : float, default=2.0
        Multiplier per further consecutive failure.
    maximum : float, default=60.0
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
            If a value is a boolean, non-numeric, or non-finite; if
            ``initial`` is not positive; if ``factor`` < 1; or if ``maximum``
            < ``initial``.
        """
        if (
            isinstance(self.initial, bool)
            or not isinstance(self.initial, (int, float))
            or not math.isfinite(self.initial)
            or self.initial <= 0
        ):
            raise ValueError("initial must be positive and finite")
        if (
            isinstance(self.factor, bool)
            or not isinstance(self.factor, (int, float))
            or not math.isfinite(self.factor)
            or self.factor < 1
        ):
            raise ValueError("factor must be finite and >= 1")
        if (
            isinstance(self.maximum, bool)
            or not isinstance(self.maximum, (int, float))
            or not math.isfinite(self.maximum)
            or self.maximum < self.initial
        ):
            raise ValueError("maximum must be finite and >= initial")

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
            If ``consecutive_failures`` is a boolean, is not an integer, or
            is less than one.

        Examples
        --------
        The delay doubles per failure until it reaches the bound, which also
        holds for a count too large to compute:

        >>> policy = BackoffPolicy(initial=1.0, factor=2.0, maximum=10.0)
        >>> [policy.delay(n) for n in (1, 2, 3, 4, 5)]
        [1.0, 2.0, 4.0, 8.0, 10.0]
        >>> policy.delay(10_000)
        10.0
        >>> policy.delay(0)
        Traceback (most recent call last):
        ...
        ValueError: consecutive_failures must be >= 1
        """
        if (
            isinstance(consecutive_failures, bool)
            or not isinstance(consecutive_failures, int)
            or consecutive_failures < 1
        ):
            raise ValueError("consecutive_failures must be >= 1")
        try:
            candidate = self.initial * self.factor ** (consecutive_failures - 1)
        except OverflowError:
            return self.maximum
        return min(candidate, self.maximum)


@dataclass(frozen=True)
class PeerLink:
    """One peer hub the daemon follows.

    Attributes
    ----------
    peer_id : str
        Peer identifier (also the journal key).
    uri : str
        Peer hub WebSocket URI (``ws://`` or ``wss://``).
    token : str | None, default=field(default=None, repr=False)
        Deprecated inline bearer token, hidden from representations.
    token_source : TokenSource | None, default=field(default=None, repr=False, compare=False)
        Preferred just-in-time file-backed bearer source, hidden from
        representations.
    batch_limit : int, default=500
        Maximum events fetched per poll page (1–10000).
    poll_interval : float, default=5.0
        Seconds between successful poll cycles of this peer.
    """

    peer_id: str
    uri: str
    token: str | None = field(default=None, repr=False)
    token_source: TokenSource | None = field(default=None, repr=False, compare=False)
    batch_limit: int = 500
    poll_interval: float = 5.0

    def __post_init__(self) -> None:
        """Validate the link shape.

        Raises
        ------
        ValueError
            If the URI scheme is not ``ws``/``wss``, the batch limit is not
            an integer within 1–10000, or the interval is not positive and
            finite.
        """
        if not (self.uri.startswith("ws://") or self.uri.startswith("wss://")):
            raise ValueError(f"uri must be ws:// or wss://, got {self.uri!r}")
        if self.token is not None and (not isinstance(self.token, str) or not self.token):
            raise ValueError("token must be a non-empty string when supplied")
        if self.token is not None and self.token_source is not None:
            raise ValueError("token and token_source are mutually exclusive")
        if (
            isinstance(self.batch_limit, bool)
            or not isinstance(self.batch_limit, int)
            or not 1 <= self.batch_limit <= 10000
        ):
            raise ValueError(f"batch_limit must be within 1-10000, got {self.batch_limit}")
        if (
            isinstance(self.poll_interval, bool)
            or not isinstance(self.poll_interval, (int, float))
            or not math.isfinite(self.poll_interval)
            or self.poll_interval <= 0
        ):
            raise ValueError("poll_interval must be positive and finite")


class SyncDaemon:
    """Durable sync of one local observer against many peer hubs.

    Construction only wires the daemon; no I/O happens until replay or poll.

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
    backoff : BackoffPolicy | None, default=None
        Failure backoff policy.
    drain_budget : DrainBudget | None, default=None
        Page, event, and wall-time limits for each due peer in one cycle.
    max_concurrency : int, default=4
        Maximum due peers synchronised simultaneously.
    clock : Callable[[], float], default=time.time
        Wall-clock source (UNIX seconds).
    elapsed_clock : Callable[[], float], default=time.monotonic
        Monotonic source for due scheduling and per-peer elapsed-time budgets.
    claim_forwarders : Sequence[ResilientClaimForwarder], default=()
        Long-lived claim forwarders notified immediately on observed peer
        release/claim events and evicted per owner when a peer link fails.

    Raises
    ------
    ValueError
        If ``links`` is empty or contains duplicate peer ids, or if
        ``max_concurrency`` is not a positive integer.
    """

    def __init__(
        self,
        *,
        local_id: str,
        links: Sequence[PeerLink],
        journal: PeerJournal,
        fetcher_factory: FetcherFactory,
        backoff: BackoffPolicy | None = None,
        drain_budget: DrainBudget | None = None,
        max_concurrency: int = 4,
        clock: Callable[[], float] = time.time,
        elapsed_clock: Callable[[], float] = time.monotonic,
        claim_forwarders: Sequence[ResilientClaimForwarder] = (),
    ) -> None:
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
        self._drain_budget = drain_budget or DrainBudget()
        self._scheduler = BoundedScheduler[PeerLink](max_concurrency)
        self._clock = clock
        self._elapsed_clock = elapsed_clock
        self._claim_forwarders = tuple(claim_forwarders)
        self._follower = JournalReplayFollower()
        self._last_export_error: str | None = None
        self._fetchers: dict[str, EventFetcher] = {}
        self._warned_unknown_kinds: dict[str, set[str]] = {link.peer_id: set() for link in links}
        self._peer_locks = {link.peer_id: asyncio.Lock() for link in links}
        self._due_at: dict[str, float | None] = {link.peer_id: None for link in links}
        self._metrics_address: tuple[str, int] | None = None
        self._states: dict[str, PeerSyncStatus] = {
            link.peer_id: PeerSyncStatus(peer_id=link.peer_id, cursor=journal.cursor(link.peer_id))
            for link in links
        }

    def _restore_last_observations(
        self, state_dir: str, *, state_descriptor: int | None = None
    ) -> None:
        """Restore non-authoritative observations from the last status snapshot.

        Journal cursors remain authoritative.  A status row is eligible only
        for the same local identity and peer, and never when it claims progress
        beyond the durable journal.
        """
        snapshot = (
            read_status(state_dir) if state_descriptor is None else read_status_at(state_descriptor)
        )
        if snapshot is None or snapshot.get("local_id") != self._local_id:
            return
        peers = snapshot.get("peers")
        if not isinstance(peers, list):
            return
        for row in peers:
            if not isinstance(row, dict):
                continue
            peer_id = row["peer_id"]
            if not isinstance(peer_id, str) or peer_id not in self._states:
                continue
            durable_cursor = self._journal.cursor(peer_id)
            saved_cursor = row["cursor"]
            if not isinstance(saved_cursor, int) or saved_cursor > durable_cursor:
                continue

            current = self._states[peer_id]
            last_success_at = row.get("last_success_at")
            if (
                isinstance(last_success_at, bool)
                or not isinstance(last_success_at, (int, float))
                or not math.isfinite(last_success_at)
            ):
                last_success_at = None
            clock_skew_seconds = row.get("clock_skew_seconds")
            if (
                isinstance(clock_skew_seconds, bool)
                or not isinstance(clock_skew_seconds, (int, float))
                or not math.isfinite(clock_skew_seconds)
            ):
                clock_skew_seconds = None
            # A restart ends the saved run of failures; it stays as earlier failures.
            earlier = sum(
                count
                for count in (row.get("earlier_failures"), row.get("consecutive_failures"))
                if isinstance(count, int) and not isinstance(count, bool) and count > 0
            )
            self._states[peer_id] = PeerSyncStatus(
                peer_id=peer_id,
                cursor=durable_cursor,
                earlier_failures=earlier,
                last_success_at=(
                    current.last_success_at
                    if current.last_success_at is not None
                    else last_success_at
                ),
                clock_skew_seconds=(
                    current.clock_skew_seconds
                    if current.clock_skew_seconds is not None
                    else clock_skew_seconds
                ),
                wire_compatibility=(
                    current.wire_compatibility
                    if current.wire_compatibility is not None
                    else parse_wire_compatibility(row.get("wire_compatibility"))
                ),
            )

    async def replay(self) -> None:
        """Seed the in-memory follower from the persisted mirror.

        Runs once at startup: every journaled event is folded through the
        follower so its cursors equal the mirror and network polling
        resumes exactly past it.
        """
        plan = self._journal.replay_plan()
        self._follower = JournalReplayFollower.from_checkpoint(plan.checkpoint)
        for peer_id, events in sorted(plan.suffixes.items()):

            async def replay_fetch(
                after_seq: int, _events: tuple[StoredEvent, ...] = events
            ) -> tuple[StoredEvent, ...]:
                return tuple(event for event in _events if event.seq > after_seq)

            await self._follower.poll(peer_id, replay_fetch)
            durable_cursor = self._journal.cursor(peer_id)
            if self._follower.cursor(peer_id) != durable_cursor:
                raise JournalIntegrityError(
                    f"checkpoint replay for {peer_id!r} ended at "
                    f"{self._follower.cursor(peer_id)}, expected {durable_cursor}"
                )

    def _peer_clock_skew_seconds(self, peer_id: str) -> float | None:
        """Return the peer's last observed clock skew, if the transport measured one.

        The core network fetcher records ``last_clock_skew`` from the peer's
        welcome timestamp on every connection; injected test fetchers may not
        carry the attribute, and a peer that advertises no usable timestamp
        leaves it ``None`` — both read as unmeasured.
        """
        skew = getattr(self._fetchers.get(peer_id), "last_clock_skew", None)
        return skew.seconds if isinstance(skew, ClockSkew) else None

    async def sync_peer(self, link: PeerLink) -> PeerDrainResult:
        """Drain one peer within the configured work budget.

        Parameters
        ----------
        link : PeerLink
            Peer to synchronise.

        Returns
        -------
        PeerDrainResult
            Caught-up or resumable partial-success result.

        Raises
        ------
        Exception
            Whatever the transport, journal, or progress validator raises;
            the caller records the failure and durable progress remains
            fail-closed.
        """
        if link.peer_id not in self._fetchers:
            self._fetchers[link.peer_id] = self._fetcher_factory(link)
        cursor_before = self._follower.cursor(link.peer_id)
        result = await drain_peer(
            peer_id=link.peer_id,
            batch_limit=link.batch_limit,
            follower=self._follower,
            journal=self._journal,
            fetcher=self._fetchers[link.peer_id],
            budget=self._drain_budget,
            elapsed_clock=self._elapsed_clock,
            warned_unknown_kinds=self._warned_unknown_kinds[link.peer_id],
        )
        if self._claim_forwarders and self._follower.cursor(link.peer_id) > cursor_before:
            fresh_events = self._follower.events_after(link.peer_id, cursor_before)
            for forwarder in self._claim_forwarders:
                forwarder.observe_events(fresh_events)
        return result

    def _record_failure(
        self,
        link: PeerLink,
        state: PeerSyncStatus,
        reason: str,
        *,
        result: PeerDrainResult | None = None,
    ) -> None:
        """Record a failed attempt: keep the last success, back off, keep the cursor.

        Parameters
        ----------
        link : PeerLink
            Peer whose attempt failed.
        state : PeerSyncStatus
            State before the attempt; its success observations are preserved.
        reason : str
            Bounded failure reason for ``last_error``.
        result : PeerDrainResult | None, default=None
            Drain result of a no-response attempt, so the cycle counters and
            the exhausted budget stay visible; ``None`` for a transport error.
        """
        failures = state.consecutive_failures + 1
        for forwarder in self._claim_forwarders:
            forwarder.invalidate_owner(link.peer_id)
        delay = self._backoff.delay(failures)
        self._due_at[link.peer_id] = self._elapsed_clock() + delay
        self._states[link.peer_id] = PeerSyncStatus(
            peer_id=link.peer_id,
            cursor=self._journal.cursor(link.peer_id),
            last_success_at=state.last_success_at,
            consecutive_failures=failures,
            earlier_failures=state.earlier_failures,
            last_error=reason[:200],
            next_attempt_at=self._clock() + delay,
            clock_skew_seconds=state.clock_skew_seconds,
            wire_compatibility=state.wire_compatibility,
            caught_up=False,
            budget_exhausted_reason=None if result is None else result.exhausted_reason,
            last_cycle_pages=0 if result is None else result.pages,
            last_cycle_events=0 if result is None else result.new_events,
            last_cycle_elapsed_seconds=None if result is None else result.elapsed_seconds,
        )

    async def _sync_due_peer(self, link: PeerLink) -> None:
        """Synchronise one still-due peer under its single-flight lock."""
        async with self._peer_locks[link.peer_id]:
            state = self._states[link.peer_id]
            due_at = self._due_at[link.peer_id]
            if due_at is not None and self._elapsed_clock() < due_at:
                return
            try:
                result = await self.sync_peer(link)
            except Exception as exc:
                self._record_failure(link, state, f"{type(exc).__name__}: {exc}")
                return
            if result.pages == 0:
                # No page completed before the wall-time budget expired: the peer
                # never answered, which is not a successful poll of any kind.
                self._record_failure(
                    link,
                    state,
                    f"no peer response within {self._drain_budget.max_seconds:g}s "
                    f"({result.exhausted_reason})",
                    result=result,
                )
                return

            finished_at = self._clock()
            self._due_at[link.peer_id] = self._elapsed_clock() + link.poll_interval
            measured_skew = self._peer_clock_skew_seconds(link.peer_id)
            observed_wire = capture_or_retain_wire_compatibility(
                self._fetchers.get(link.peer_id), finished_at, state.wire_compatibility
            )
            self._states[link.peer_id] = PeerSyncStatus(
                peer_id=link.peer_id,
                cursor=self._journal.cursor(link.peer_id),
                last_success_at=finished_at,
                consecutive_failures=0,
                earlier_failures=state.earlier_failures + state.consecutive_failures,
                last_error=None,
                next_attempt_at=finished_at + link.poll_interval,
                clock_skew_seconds=(
                    measured_skew if measured_skew is not None else state.clock_skew_seconds
                ),
                wire_compatibility=observed_wire,
                caught_up=result.caught_up,
                budget_exhausted_reason=result.exhausted_reason,
                last_cycle_pages=result.pages,
                last_cycle_events=result.new_events,
                last_cycle_elapsed_seconds=result.elapsed_seconds,
            )

    async def run_cycle(self) -> SyncStatus:
        """Synchronise every due peer once and return the snapshot.

        Returns
        -------
        SyncStatus
            Snapshot after the cycle (also the return of
            :meth:`status`).
        """
        now = self._elapsed_clock()
        due: list[PeerLink] = []
        for link in self._links:
            due_at = self._due_at[link.peer_id]
            if due_at is None or now >= due_at:
                due.append(link)
        await self._scheduler.run(due, self._sync_due_peer)
        return self.status()

    def next_cycle_delay(self) -> float:
        """Return seconds until the earliest scheduled peer attempt.

        Returns
        -------
        float
            Non-negative delay. Before the first cycle, peers are immediately
            due and the delay is zero.
        """
        now = self._elapsed_clock()
        attempts = [due_at for due_at in self._due_at.values() if due_at is not None]
        if not attempts:
            return 0.0
        return max(0.0, min(attempts) - now)

    @property
    def last_export_error(self) -> str | None:
        """Return the bounded advisory export error from the latest cycle, if any."""
        return self._last_export_error

    @property
    def metrics_address(self) -> tuple[str, int] | None:
        """Return the active ``(host, port)`` metrics HTTP listener, if enabled."""
        return self._metrics_address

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
            export_error=self._last_export_error,
        )

    async def run(
        self,
        *,
        state_dir: str,
        stop: Callable[[], bool],
        sleeper: AsyncSleeper,
        observed_export_file: str | None = None,
        observed_source_id: str | None = None,
        metrics_bind: str | None = None,
    ) -> None:
        """Run cycles until ``stop()`` is true, persisting status each time.

        Parameters
        ----------
        state_dir : str
            Where the status snapshot is written.
        stop : Callable[[], bool]
            Polled between cycles; ``True`` ends the loop.
        sleeper : AsyncSleeper
            Awaited until the earliest per-peer due time between cycles
            (injected so tests drive time).
        observed_export_file : str | None, default=None
            Optional atomic Studio export outside the state tree, after each cycle.
        observed_source_id : str | None, default=None
            Stable export label. Both export options are required together.
        metrics_bind : str | None, default=None
            Optional ``HOST:PORT`` bind address serving read-only Prometheus
            ``/metrics`` and JSON ``/health`` / ``/healthz`` endpoints.

        Raises
        ------
        ValueError
            If export options are unpaired or misconfigured at startup, or if
            ``metrics_bind`` is invalid.
        JournalIntegrityError
            If another live writer owns the state directory or replay finds
            corrupt or cursor-mismatched journal state, or journal/root integrity
            fails during export. Runtime advisory export limit or destination I/O
            failures are recorded in ``export_error`` without stopping peer sync.
        """
        if bool(observed_export_file) != bool(observed_source_id):
            raise ValueError("export file and source id must be supplied together")
        if observed_export_file is not None and observed_source_id is not None:
            from synapse_fleet.observed_export import validate_observed_export_target

            validate_observed_export_target(state_dir, observed_export_file, observed_source_id)
        metrics_server = None
        if metrics_bind is not None:
            from synapse_fleet.metrics_http import MetricsHttpServer

            metrics_server = MetricsHttpServer(metrics_bind, self.status, clock=self._clock)
        with self._journal.writer_lock(self._local_id) as lease:
            detached: JournalLockError | None = None
            watchdog_period = watchdog_interval_seconds()
            if metrics_server is not None:
                self._metrics_address = await metrics_server.start()

            async def serve() -> None:
                """Replay, restore, then publish one status per cycle until ``stop``."""
                await self.replay()
                with lease.borrow_root() as root_descriptor:
                    self._restore_last_observations(state_dir, state_descriptor=root_descriptor)
                writer_generation = self._journal.writer_generation
                sd_notify("READY=1")
                try:
                    while True:
                        snapshot = replace(
                            await self.run_cycle(), writer_generation=writer_generation
                        )
                        with lease.borrow_root() as root_descriptor:
                            write_status_at(root_descriptor, snapshot)
                        if observed_export_file is not None and observed_source_id is not None:
                            from synapse_fleet.observed_export import export_observed

                            try:
                                await export_observed(
                                    state_dir,
                                    observed_export_file,
                                    observed_source_id,
                                    journal=self._journal,
                                )
                            except (ValueError, OSError) as exc:
                                lease.check_attached()
                                detail = str(exc).strip() or type(exc).__name__
                                self._last_export_error = detail[:200]
                                with lease.borrow_root() as root_descriptor:
                                    write_status_at(
                                        root_descriptor,
                                        replace(snapshot, export_error=self._last_export_error),
                                    )
                            else:
                                if self._last_export_error is not None:
                                    self._last_export_error = None
                                    with lease.borrow_root() as root_descriptor:
                                        write_status_at(
                                            root_descriptor,
                                            replace(snapshot, export_error=None),
                                        )
                        sd_notify("WATCHDOG=1")
                        if stop():
                            return
                        await sleeper(self.next_cycle_delay())
                finally:
                    sd_notify("STOPPING=1")

            serving = asyncio.create_task(serve())

            async def watch_root() -> None:
                """Interrupt an idle or in-flight cycle after root detachment."""
                nonlocal detached
                tick = 0.5 if watchdog_period is None else min(0.5, watchdog_period)
                last_heartbeat = self._elapsed_clock()
                await asyncio.sleep(tick)
                # Once the daemon has ended its stopping notice is out, and nothing may follow it.
                while not serving.done():
                    try:
                        lease.check_attached()
                    except JournalLockError as exc:
                        detached = exc
                        serving.cancel()
                        return
                    if (
                        watchdog_period is not None
                        and self._elapsed_clock() - last_heartbeat >= watchdog_period
                    ):
                        sd_notify("WATCHDOG=1")
                        last_heartbeat = self._elapsed_clock()
                    await asyncio.sleep(tick)

            watcher = asyncio.create_task(watch_root())
            try:
                await serving
            except asyncio.CancelledError:
                if detached is not None:
                    raise detached from None
                raise
            finally:
                watcher.cancel()
                await asyncio.gather(watcher, return_exceptions=True)
                self._metrics_address = None
                if metrics_server is not None:
                    await metrics_server.close()
