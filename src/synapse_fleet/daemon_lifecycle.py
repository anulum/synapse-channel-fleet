# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — daemon signal lifecycle
"""Drain the CLI daemon on stop signals and restore the caller’s handlers."""

from __future__ import annotations

import asyncio
import signal
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from threading import Lock
from types import FrameType
from typing import cast

from synapse_fleet.sync_daemon import SyncDaemon

_signal_owner = Lock()
SignalHandler = Callable[[int, FrameType | None], object] | int


@contextmanager
def _stop_signals(request_stop: Callable[[], None]) -> Iterator[None]:
    """Queue an orderly stop and restore each process handler on every exit.

    Use Python signal handlers on all platforms. Replacing an asyncio callback
    would discard the previous registration, which the loop cannot return.
    Callbacks run on the loop so that a signal can wake an idle poll safely.
    """
    loop = asyncio.get_running_loop()

    def receive_stop(_signum: int, _frame: FrameType | None) -> None:
        """Schedule the stop without mutating asyncio objects in a signal handler."""
        loop.call_soon_threadsafe(request_stop)

    with ExitStack() as handlers:
        if not _signal_owner.acquire(blocking=False):
            raise ValueError("another daemon already owns the process stop signals")
        handlers.callback(_signal_owner.release)
        for signum in signal.Signals:
            if signum.name not in {"SIGINT", "SIGTERM", "SIGBREAK"}:
                continue
            raw_handler = signal.getsignal(signum)
            # Refuse an unknown native disposition before replacing it.
            previous: SignalHandler = (
                raw_handler if callable(raw_handler) else signal.Handlers(cast(int, raw_handler))
            )
            signal.signal(signum, receive_stop)
            handlers.callback(signal.signal, signum, previous)
        yield


async def run_daemon(
    daemon: SyncDaemon,
    state_dir: str,
    once: bool,
    export_file: str | None = None,
    source_id: str | None = None,
    metrics_bind: str | None = None,
) -> None:
    """Drive the real daemon to its drain boundary and release its writer normally.

    Run in the main thread. The caller regains its signal handlers on return,
    cancellation or startup failure. For concurrent embedded daemons, use
    SyncDaemon.run with application-managed stop predicates.

    Parameters
    ----------
    daemon : SyncDaemon
        Wired durable daemon.
    state_dir : str
        Status snapshot location.
    once : bool
        Stop after a single replay and cycle.
    export_file : str | None, default=None
        Destination of the observed-state export, paired with ``source_id``.
    source_id : str | None, default=None
        Stable label of the observed-state export, paired with ``export_file``.
    metrics_bind : str | None, default=None
        Optional ``HOST:PORT`` bind address for read-only ``/metrics`` and
        ``/health`` HTTP endpoints.

    Raises
    ------
    ValueError
        If a process signal handler cannot be installed, another CLI runner
        owns the signals or daemon configuration is invalid.
    """
    stopping = {"flag": once}
    requested = asyncio.Event()
    if once:
        requested.set()

    def request_stop() -> None:
        """Set the stop predicate consumed after the daemon's next complete cycle."""
        stopping["flag"] = True
        requested.set()

    async def sleep_until_stop(delay: float) -> None:
        """Wake an idle daemon on stop without cancelling its in-flight writer task."""
        try:
            await asyncio.wait_for(requested.wait(), timeout=delay)
        except TimeoutError:
            pass

    with _stop_signals(request_stop):
        await daemon.run(
            state_dir=state_dir,
            stop=lambda: stopping["flag"],
            sleeper=sleep_until_stop,
            observed_export_file=export_file,
            observed_source_id=source_id,
            metrics_bind=metrics_bind,
        )
