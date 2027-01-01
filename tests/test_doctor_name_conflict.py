# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — doctor probe beside its own daemon
"""A real hub refuses a second connection under one name; the doctor tells that apart."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore, StoredEvent
from websockets.asyncio.client import connect

from claim_forward_test_support import running_hub
from hang_guard import HANG_GUARD_SECONDS
from peer_refusal_process_support import refusal_peer
from synapse_fleet.doctor import LOCAL_IDENTITY_IN_USE, NAME_CONFLICT_RETRY_DELAYS, diagnose
from synapse_fleet.peer_probe_failure import PeerProbeError, is_name_conflict
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import redacted_peer_error

LOCAL_ID = "fleet-a"


@asynccontextmanager
async def _open_hub() -> AsyncIterator[str]:
    """Serve one real hub and close its in-memory journal afterwards."""
    journal = EventStore(":memory:")
    try:
        async with running_hub(SynapseHub(hub_id="hub-b", journal=journal)) as uri:
            yield uri
    finally:
        journal.close()


@asynccontextmanager
async def _held_name(uri: str) -> AsyncIterator[Callable[[], Awaitable[None]]]:
    """Hold ``LOCAL_ID`` on the hub, as a running daemon does during a pull."""
    holder = await connect(uri)
    try:
        await holder.send(
            json.dumps(
                {"sender": LOCAL_ID, "type": "heartbeat", "target": "System", "payload": "online"}
            )
        )
        await holder.recv()

        async def release() -> None:
            await holder.close()

        yield release
    finally:
        await holder.close()


async def _refusal(uri: str) -> Exception:
    """Return the actual failure of one pull the hub refused."""
    fetch = network_fetcher(uri, local_id=LOCAL_ID, timeout=HANG_GUARD_SECONDS)
    with pytest.raises(Exception) as caught:
        await fetch(0)
    assert isinstance(caught.value, Exception)
    return caught.value


def _counting(fetch: EventFetcher, calls: list[int]) -> Callable[[PeerLink], EventFetcher]:
    """Count probe attempts through the real fetcher."""

    async def counted(after_seq: int) -> list[StoredEvent]:
        calls.append(after_seq)
        return list(await fetch(after_seq))

    return lambda _link: counted


async def test_a_held_name_is_retried_then_reported_as_identity_in_use(tmp_path: Path) -> None:
    """Every attempt refused as a name conflict is not called unreachable."""
    async with _open_hub() as uri:
        async with _held_name(uri):
            calls: list[int] = []
            report = await diagnose(
                local_id=LOCAL_ID,
                links=[PeerLink(peer_id="hub-b", uri=uri)],
                state_dir=tmp_path / "state",
                fetcher_factory=_counting(
                    network_fetcher(uri, local_id=LOCAL_ID, timeout=HANG_GUARD_SECONDS), calls
                ),
                name_conflict_retry_delays=(0.01, 0.01),
            )
    peer = report.peers[0]
    assert len(calls) == 3
    assert peer.reachable is False
    assert peer.failure_kind == "transport"
    assert peer.error == "Peer probe failed."
    assert LOCAL_IDENTITY_IN_USE in peer.warnings
    assert "peer unreachable" not in peer.warnings
    assert report.healthy is False


async def test_a_name_released_between_attempts_is_reachable(tmp_path: Path) -> None:
    """The probe that meets a daemon pull succeeds once the pull ends."""
    async with _open_hub() as uri:
        async with _held_name(uri) as release:
            real = network_fetcher(uri, local_id=LOCAL_ID, timeout=HANG_GUARD_SECONDS)
            calls: list[int] = []

            async def first_refused(after_seq: int) -> list[StoredEvent]:
                calls.append(after_seq)
                try:
                    return list(await real(after_seq))
                except Exception:
                    await release()
                    raise

            report = await diagnose(
                local_id=LOCAL_ID,
                links=[PeerLink(peer_id="hub-b", uri=uri)],
                state_dir=tmp_path / "state",
                fetcher_factory=lambda _link: first_refused,
                monotonic=iter([0.0, 10.0, 10.05]).__next__,
                name_conflict_retry_delays=(0.05,),
            )
    peer = report.peers[0]
    assert len(calls) == 2
    assert peer.reachable is True
    assert peer.rtt_ms == pytest.approx(50.0)
    assert LOCAL_IDENTITY_IN_USE not in peer.warnings
    assert "peer unreachable" not in peer.warnings


async def test_another_failure_is_not_retried(tmp_path: Path) -> None:
    """Only the exact name conflict is repeated."""
    calls: list[int] = []

    async def refused(after_seq: int) -> list[StoredEvent]:
        calls.append(after_seq)
        raise ConnectionError("refused")

    report = await diagnose(
        local_id=LOCAL_ID,
        links=[PeerLink(peer_id="hub-b", uri="ws://127.0.0.1:9")],
        state_dir=tmp_path / "state",
        fetcher_factory=lambda _link: refused,
    )
    assert calls == [0]
    assert "peer unreachable" in report.peers[0].warnings
    assert LOCAL_IDENTITY_IN_USE not in report.peers[0].warnings


async def test_only_close_4009_with_the_exact_reason_is_a_name_conflict() -> None:
    """Other close codes, other reasons and a dropped transport do not count."""
    async with _open_hub() as uri:
        async with _held_name(uri):
            assert is_name_conflict(await _refusal(uri)) is True
    for code, reason in ((4009, "superseded"), (4010, "name conflict"), (None, "")):
        async with refusal_peer(close_code=code, reason=reason) as uri:
            assert is_name_conflict(await _refusal(uri)) is False
    assert is_name_conflict(ConnectionError("name conflict")) is False


async def test_redaction_keeps_the_name_conflict_and_drops_the_chain() -> None:
    """A token-bearing failure loses its chain but not the refusal category."""
    async with _open_hub() as uri:
        async with _held_name(uri):
            original = await _refusal(uri)
    safe = redacted_peer_error(original, "token-value")
    assert isinstance(safe, PeerProbeError)
    assert safe.__cause__ is None
    assert safe.name_conflict is True
    assert is_name_conflict(safe) is True
    plain = redacted_peer_error(ConnectionError("refused"), "token-value")
    assert is_name_conflict(plain) is False


@pytest.mark.parametrize(
    "delays", [(-0.1,), (float("inf"),), (float("nan"),), (10**400,), (0.1, True)]
)
async def test_retry_delays_must_be_finite_and_nonnegative(
    tmp_path: Path, delays: tuple[float, ...]
) -> None:
    """A wait that cannot be honoured is refused before any probe."""
    with pytest.raises(ValueError, match="name-conflict retry delays"):
        await diagnose(
            local_id=LOCAL_ID,
            links=[],
            state_dir=tmp_path / "state",
            fetcher_factory=lambda _link: network_fetcher("ws://127.0.0.1:9", local_id=LOCAL_ID),
            name_conflict_retry_delays=delays,
        )


def test_the_default_waits_outlast_a_pull_and_stay_short() -> None:
    """Four attempts across 0.7 s: longer than a pull, short for an operator."""
    assert NAME_CONFLICT_RETRY_DELAYS == (0.1, 0.2, 0.4)
