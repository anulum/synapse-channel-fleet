# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal timing on the executing host
"""Measure in-memory coding and local journal I/O on the same event batches."""

import argparse
import json
import math
import os
import platform
import statistics
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import get_clock_info, perf_counter_ns

import synapse_channel
from synapse_channel.federation_api.models import JournalInstance, StoredEvent

import synapse_fleet
from synapse_fleet.journal_codec import decode_journal, encode_event_batch
from synapse_fleet.peer_journal import PeerJournal

_PEER = "peer-b"
_INSTANCE = JournalInstance(instance="b" * 32, floor=0)


def verify_replay(expected: list[StoredEvent], observed: list[StoredEvent], cursor: int) -> None:
    """Discard a measurement if replay changed any event or its final cursor."""
    if observed != expected or cursor != expected[-1].seq:
        raise RuntimeError("journal timing discarded because the replay differed")


def _sample(batch: list[StoredEvent]) -> dict[str, int]:
    """Time complete calls and verify their results outside the measured intervals."""
    expected = deepcopy(batch)
    start = perf_counter_ns()
    raw, tail = encode_event_batch(_PEER, batch, after_seq=0)
    encoded = perf_counter_ns()
    decoded = decode_journal(_PEER, raw)
    finished = perf_counter_ns()
    with TemporaryDirectory() as directory:
        state = Path(directory) / "mirror"
        journal = PeerJournal(state)
        with journal.writer_lock("benchmark"):
            write_start = perf_counter_ns()
            cursor = journal.append_events(
                _PEER, batch, journal_instance=_INSTANCE, verify_journal_instance=True
            )
            write_end = perf_counter_ns()
        read_start = perf_counter_ns()
        reopened = PeerJournal(state, create=False)
        events = reopened.read_events(_PEER, recover=False)
        read_end = perf_counter_ns()
        verify_replay(expected, decoded, tail)
        verify_replay(expected, batch, cursor)
        verify_replay(expected, events, reopened.cursor(_PEER))
    return {
        "encode": encoded - start,
        "decode": finished - encoded,
        "append": write_end - write_start,
        "reopen_read": read_end - read_start,
    }


def _summary(samples: list[int]) -> dict[str, object]:
    """Report elapsed nanoseconds and the type A standard uncertainty of the mean."""
    return {
        "samples_ns": samples,
        "median_ns": statistics.median(samples),
        "mean_ns": statistics.mean(samples),
        "mean_standard_uncertainty_ns": statistics.stdev(samples) / math.sqrt(len(samples)),
    }


def _measure(size: int, repetitions: int) -> dict[str, object]:
    """Warm up each operation once and keep every subsequent observation."""
    batch = [
        StoredEvent(
            seq=i,
            ts=1000.0 + i,
            kind="task_update",
            payload={"task_id": f"item-{i}", "status": "running", "progress": [i, size]},
        )
        for i in range(1, size + 1)
    ]
    warmup = _sample(batch)
    samples = [_sample(batch) for _ in range(repetitions)]
    return {
        "events": size,
        "operations": {key: _summary([row[key] for row in samples]) for key in warmup},
    }


def main(argv: list[str] | None = None) -> None:
    """Print a JSON report for single events and 64-event batches."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, choices=range(2, 31), default=7)
    args = parser.parse_args(argv)
    report = {
        "format": 1,
        "python": platform.python_version(),
        "fleet": synapse_fleet.__version__,
        "core": synapse_channel.__version__,
        "system": platform.system(),
        "machine": platform.machine(),
        "journal_backend": os.name,
        "clock_resolution_seconds": get_clock_info("perf_counter").resolution,
        "batches": [_measure(size, args.samples) for size in (1, 64)],
    }
    print(json.dumps(report, allow_nan=False, indent=2))


if __name__ == "__main__":
    main()
