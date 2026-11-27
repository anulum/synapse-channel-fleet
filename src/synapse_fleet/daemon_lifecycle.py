# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — daemon signal lifecycle
"""Drain the CLI daemon after native or event-loop stop signals without cancellation."""

from __future__ import annotations

import asyncio
import os
import signal
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import FrameType
from typing import cast

from synapse_fleet.sync_daemon import SyncDaemon

SignalHandler = Callable[[int, FrameType | None], object] | int


@contextmanager
def _stop_signals(request_stop: Callable[[], None]) -> Iterator[None]:
    """Install stop callbacks and restore raw handlers on loops without signal support.

    POSIX uses the event loop's existing signal machinery. Windows uses Python
    signal handlers because its event loops do not implement that machinery;
    Ctrl+C and Ctrl+Break request the same normal daemon drain boundary.
    """
    loop = asyncio.get_running_loop()
    signums = [signal.SIGINT, signal.SIGTERM]
    if os.name == "nt":
        signums.append(signal.Signals["SIGBREAK"])
    installed: dict[int, SignalHandler] = {}

    def receive_stop(_signum: int, _frame: FrameType | None) -> None:
        """Request an orderly cycle drain instead of raising KeyboardInterrupt."""
        request_stop()

    try:
        for signum in signums:
            try:
                loop.add_signal_handler(signum, request_stop)
            except NotImplementedError:
                raw_handler = signal.getsignal(signum)
                # Enum validation refuses unknown native handlers before mutation.
                previous = (
                    raw_handler
                    if callable(raw_handler)
                    else signal.Handlers(cast(int, raw_handler))
                )
                signal.signal(signum, receive_stop)
                installed[signum] = previous
        yield
    finally:
        for installed_signum, original_handler in reversed(installed.items()):
            signal.signal(installed_signum, original_handler)


async def run_daemon(
    daemon: SyncDaemon,
    state_dir: str,
    once: bool,
    export_file: str | None = None,
    source_id: str | None = None,
    metrics_bind: str | None = None,
) -> None:
    """Drive the real daemon to its drain boundary and release its writer normally.

    Parameters
    ----------
    daemon : SyncDaemon
        Wired durable daemon.
    state_dir : str
        Status snapshot location.
    once : bool
        Stop after a single replay and cycle.
    export_file, source_id : str or None
        Optional paired observed-state export destination and stable label.
    metrics_bind : str or None, optional
        Optional ``HOST:PORT`` bind address for read-only ``/metrics`` and
        ``/health`` HTTP endpoints.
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
