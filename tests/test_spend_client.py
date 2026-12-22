# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the reservation client against a real owner hub and a lossy network
"""Idempotent retries, lost-reply recovery, fail-closed unavailability and fencing."""

import asyncio
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.peer_identity import PeerRegistrationSigner
from synapse_channel.core.spend_epoch import sign_owner_revocation
from synapse_channel.core.spend_ledger import SpendLedger
from synapse_channel.federation_api.spend import SpendTransportError, SpendTransportTimeoutError
from websockets.asyncio.server import ServerConnection, serve

from hang_guard import HANG_GUARD_SECONDS
from spend_owner_support import (
    OPERATOR_KEY,
    OPERATOR_KEYS,
    OWNER,
    ledger,
    lossy_proxy,
    one_name_at_a_time,
    owner_hub,
    reservation,
    served,
    write_json,
)
from synapse_fleet import spend_client
from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.spend_client import (
    ResilientSpendClient,
    SpendDisabledError,
    SpendOwnerUnavailable,
)
from synapse_fleet.spend_revocations import RevocationStore, RevocationStoreError

FAST = RetryPolicy(attempts=3, initial_backoff=0.01, max_backoff=0.02)


@pytest.fixture(autouse=True)
def _one_name_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every request waits for its answer and for the owner to let go of the caller's name.

    A loaded host can answer late or keep the previous connection's name bound for a
    while; neither may decide an outcome here (``spend_owner_support.one_name_at_a_time``).
    """
    one_name_at_a_time(monkeypatch)


def _client(uri: str, signer: PeerRegistrationSigner, **options: Any) -> ResilientSpendClient:
    options.setdefault("revocations", tuple)
    options.setdefault("owner_hub_id", OWNER)
    return ResilientSpendClient(
        uri=uri,
        local_id="fleet-a",
        signer=signer,
        retry=FAST,
        timeout=HANG_GUARD_SECONDS,
        **options,
    )


def _grants(spend: SpendLedger) -> list[dict[str, Any]]:
    return [event for event in spend.audit("pool-a") if event["kind"] == "grant"]


async def test_a_grant_is_usable_replayed_by_key_and_settled(tmp_path: Path) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        client = _client(uri, signer)
        first = await client.reserve(reservation())
        again = await client.reserve(reservation())
        refused = await client.reserve(reservation(key="k2", upper_bound="31"))
        settled = await client.settle(
            {
                "pool_id": "pool-a",
                "reservation_id": first.response["reservation_id"],
                "usage_ref": "u1",
                "amount": "5",
                "provenance": "billed",
                "final": True,
            }
        )
    assert first.admitted and first.usable and not first.recovered and first.attempts == 1
    assert again.response == first.response
    assert not refused.admitted and not refused.usable
    assert settled["settled"] is True
    assert len(_grants(spend)) == 1


async def test_a_lost_reply_is_recovered_by_key_without_a_second_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner, lossy_proxy(owner, lose_replies=1) as proxy:
        one_name_at_a_time(monkeypatch, proxy)
        outcome = await _client(proxy.uri, signer).reserve(reservation())
    assert outcome.admitted and outcome.usable and outcome.recovered
    assert outcome.attempts == 2  # the reserve that timed out, then the query
    assert len(_grants(spend)) == 1


async def test_a_request_that_never_arrived_is_sent_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner, lossy_proxy(owner, lose_requests=1) as proxy:
        one_name_at_a_time(monkeypatch, proxy)
        outcome = await _client(proxy.uri, signer).reserve(reservation())
    assert outcome.admitted and not outcome.recovered
    assert outcome.attempts == 3  # lost reserve, query finding nothing, reserve again
    assert len(_grants(spend)) == 1


async def test_a_failed_query_falls_back_to_an_idempotent_reserve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner, lossy_proxy(owner, lose_replies=2) as proxy:
        one_name_at_a_time(monkeypatch, proxy)
        outcome = await _client(proxy.uri, signer).reserve(reservation())
    assert outcome.admitted and not outcome.recovered
    assert outcome.attempts == 3  # lost reserve, lost query, replayed reserve
    assert len(_grants(spend)) == 1


async def test_recovery_waits_until_the_owner_releases_the_timed_out_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The query after a timeout waits the first backoff, so it does not meet the old name.

    The owner keeps the timed-out connection's name bound for 0.3 s after the client
    gives up, and refuses a registration of that name meanwhile, as a live owner does
    until it has noticed the close. Asked at once, the query would be refused, the
    stored answer never read, and the reservation sent a second time.
    """
    now = 0.0
    held_until = 0.0
    calls: list[str] = []
    stored = {"admitted": False, "reason": "pool exhausted"}

    async def sleep(seconds: float) -> None:
        nonlocal now
        now += seconds

    async def owner(action: str, document: Any, **options: Any) -> dict[str, Any]:
        nonlocal held_until
        calls.append(action)
        if now < held_until:
            raise SpendTransportError("the owner refused the request: 'name conflict'")
        if len(calls) == 1:
            held_until = now + 0.3
            raise SpendTransportTimeoutError("no answer in time; query by key")
        return {"found": True, "response": stored} if action == "query" else stored

    monkeypatch.setattr(spend_client, "request_spend", owner)
    client = ResilientSpendClient(
        uri="ws://owner.invalid",
        local_id="fleet-a",
        retry=RetryPolicy(attempts=3, initial_backoff=0.5, max_backoff=1.0),
        revocations=tuple,
        owner_hub_id=OWNER,
        sleep=sleep,
    )
    outcome = await client.reserve(reservation())
    assert calls == ["reserve", "query"]
    assert outcome.recovered and outcome.attempts == 2
    assert outcome.response == stored
    assert now == 0.5


async def test_an_unreachable_owner_fails_closed() -> None:
    client = ResilientSpendClient(
        uri="ws://127.0.0.1:9",
        local_id="fleet-a",
        retry=FAST,
        revocations=tuple,
        owner_hub_id=OWNER,
    )
    with pytest.raises(SpendOwnerUnavailable, match="did not answer after 3 requests"):
        await client.reserve(reservation())
    with pytest.raises(SpendOwnerUnavailable, match="settlement"):
        await client.settle({"pool_id": "pool-a"})


async def test_interrupted_handshake_fails_closed_with_the_bounded_retry_budget() -> None:
    """A real owner socket closing mid-upgrade gives no grant or settlement."""
    handshakes = 0

    async def disconnect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal handshakes
        try:
            header = await reader.readuntil(b"\r\n\r\n")
            assert b"Upgrade: websocket" in header
            handshakes += 1
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(disconnect, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        client = ResilientSpendClient(
            uri=f"ws://127.0.0.1:{port}",
            local_id="fleet-a",
            retry=FAST,
            revocations=tuple,
            owner_hub_id=OWNER,
        )
        with pytest.raises(SpendOwnerUnavailable, match="did not answer after 3 requests"):
            await client.reserve(reservation())
        with pytest.raises(SpendOwnerUnavailable, match="settlement"):
            await client.settle({"pool_id": "pool-a"})
    assert handshakes == 6


async def test_a_lost_settlement_reply_is_retried_idempotently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner:
        grant = await _client(owner, signer).reserve(reservation())
        settle = {
            "pool_id": "pool-a",
            "reservation_id": grant.response["reservation_id"],
            "usage_ref": "u1",
            "amount": "5",
            "provenance": "billed",
            "final": False,
        }
        async with lossy_proxy(owner, lose_replies=1) as proxy:
            one_name_at_a_time(monkeypatch, proxy)
            settled = await _client(proxy.uri, signer).settle(settle)
    assert settled["settled"] is True
    assert len([e for e in spend.audit("pool-a") if e["kind"] == "settlement"]) == 1


async def test_a_grant_of_a_revoked_epoch_is_admitted_but_not_usable(tmp_path: Path) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    store_dir = tmp_path / "revocations"
    store_dir.mkdir(mode=0o700)
    store = RevocationStore(store_dir, keys=OPERATOR_KEYS)
    checkpoint = spend.checkpoint("pool-a")
    signed = sign_owner_revocation(
        {
            "pool_id": "pool-a",
            "revoked_epoch": 1,
            "new_epoch": 2,
            "new_owner_hub_id": "owner-hub-2",
            "ledger_sequence": checkpoint["sequence"],
            "ledger_digest": checkpoint["digest"],
            "attestation": "host_retired",
            "cause": "owner host lost",
            "issued_at": "2026-10-01T00:00:00Z",
        },
        OPERATOR_KEY,
        "operator-1",
    )
    store.add(signed)
    store.add(signed)  # recording the same revocation twice is harmless
    async with served(hub) as uri:
        outcome = await _client(uri, signer, revocations=store.load).reserve(reservation())
    assert outcome.admitted and not outcome.usable
    assert len(store.load()) == 1


def test_the_revocation_store_verifies_on_write_and_on_every_read(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    with pytest.raises(RevocationStoreError):
        RevocationStore(shared, keys=OPERATOR_KEYS)
    store_dir = tmp_path / "revocations"
    store_dir.mkdir(mode=0o700)
    store = RevocationStore(store_dir, keys=OPERATOR_KEYS)
    with pytest.raises(RevocationStoreError, match="documented fields"):
        store.add({"revocation": {}, "key_id": "x", "signature": "y"})
    tampered = store_dir / "tampered.json"
    write_json(tampered, {"keys": OPERATOR_KEYS, "document": {"revocation": {}}})
    with pytest.raises(RevocationStoreError, match="tampered.json is invalid"):
        store.load()
    os.remove(tampered)
    write_json(store_dir / "garbage.json", "not a record")
    with pytest.raises(RevocationStoreError, match="garbage.json must hold exactly"):
        store.load()


async def test_an_expired_grant_replayed_later_is_admitted_but_not_usable(tmp_path: Path) -> None:
    """The stored grant replays byte for byte, but expiry blocks new work.

    "Later" is the client's injected clock half a second past the owner's stamped
    expiry, so no outcome depends on how long the host takes to answer.
    """
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        fresh = await _client(uri, signer, max_clock_skew_seconds=0).reserve(
            reservation(wall_seconds=600)
        )
        expiry = datetime.fromisoformat(str(fresh.response["expires_at"]).replace("Z", "+00:00"))
        later = _client(
            uri, signer, max_clock_skew_seconds=0, clock=lambda: expiry + timedelta(seconds=0.5)
        )
        replayed = await later.reserve(reservation(wall_seconds=600))
        cautious = _client(uri, signer, max_clock_skew_seconds=30)
        short = await cautious.reserve(reservation(key="k2", wall_seconds=20))
    assert fresh.usable and replayed.admitted and not replayed.usable
    assert replayed.response == fresh.response
    assert short.admitted and not short.usable  # within the clock-skew margin
    assert spend.status("pool-a", now=datetime.now(UTC))["outstanding"] == "40"
    with pytest.raises(ValueError, match="non-negative"):
        ResilientSpendClient(
            uri="ws://x",
            local_id="fleet-a",
            revocations=tuple,
            owner_hub_id=OWNER,
            max_clock_skew_seconds=-1,
        )


@pytest.mark.parametrize(
    ("margin", "remaining", "usable"),
    [
        (0.0, 0.0, False),
        (0.0, 1.0, True),
        (30.0, 29.0, False),
        (30.0, 30.0, False),
        (30.0, 31.0, True),
    ],
)
async def test_a_replayed_grant_uses_the_current_clock_and_exact_skew_boundary(
    tmp_path: Path, margin: float, remaining: float, usable: bool
) -> None:
    """A real owner's original grant stays counted while the current use time changes."""
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        original = await _client(uri, signer).reserve(reservation(wall_seconds=1000))
        assert original.usable
        expiry = datetime.fromisoformat(str(original.response["expires_at"]).replace("Z", "+00:00"))
        now = expiry - timedelta(seconds=remaining)
        replay = await _client(
            uri, signer, clock=lambda: now, max_clock_skew_seconds=margin
        ).reserve(reservation(wall_seconds=1000))
        assert replay.response == original.response
        assert replay.admitted and replay.usable is usable
        assert len(_grants(spend)) == 1
        assert spend.status("pool-a", now=now)["outstanding"] == "20"
        settlement = await _client(uri, signer).settle(
            {
                "pool_id": "pool-a",
                "reservation_id": original.response["reservation_id"],
                "usage_ref": "clock-boundary-usage",
                "amount": "5",
                "provenance": "billed",
                "final": True,
            }
        )
        assert settlement["settled"] is True
        assert spend.status("pool-a", now=now)["outstanding"] == "0"


@pytest.mark.parametrize("expires_at", [None, "soon", "2099-01-01T00:00:00"])
async def test_an_admitted_answer_without_a_valid_expiry_is_not_usable(
    expires_at: str | None,
) -> None:
    """Fail closed on the owner's answer itself: a real server answering an admitted grant."""
    response: dict[str, object] = {
        "admitted": True,
        "pool_id": "pool-a",
        "epoch": 1,
        "unit": "USD",
        "reservation_id": "rsv-bound",
    }  # bound to the request in every other respect, so only the expiry decides
    if expires_at is not None:
        response["expires_at"] = expires_at

    async def handler(connection: ServerConnection) -> None:
        await connection.recv()
        await connection.send(
            json.dumps(
                {"type": "spend_result", "spend_action": "reserve", "spend_result": response}
            )
        )

    async with serve(handler, "127.0.0.1", 0) as server:
        uri = f"ws://127.0.0.1:{next(iter(server.sockets)).getsockname()[1]}"
        outcome = await ResilientSpendClient(
            uri=uri, local_id="fleet-a", retry=FAST, revocations=tuple, owner_hub_id=OWNER
        ).reserve(reservation())
    assert outcome.admitted and not outcome.usable


async def test_a_grantee_reads_the_headroom_and_a_lost_reply_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner:
        await _client(owner, signer).reserve(reservation())
        async with lossy_proxy(owner, lose_replies=1) as proxy:
            one_name_at_a_time(monkeypatch, proxy)
            reading = await _client(proxy.uri, signer).status("pool-a")
        hidden = await _client(owner, signer).status("pool-z")
    status = reading["status"]
    assert reading["found"] is True and isinstance(status, dict)
    assert status["headroom"] == spend.status("pool-a", now=datetime.now(UTC))["headroom"]
    assert hidden == {"found": False}


async def test_a_status_read_without_an_answer_is_unavailable(tmp_path: Path) -> None:
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as owner:
        pass
    with pytest.raises(SpendOwnerUnavailable, match="status read"):
        await _client(owner, signer).status("pool-a")


async def test_without_a_revocation_source_no_reservation_is_sent(tmp_path: Path) -> None:
    """Spend disabled: reserve refuses before any request; settle and status still work."""
    spend = ledger(tmp_path)
    hub, signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        granted = await _client(uri, signer).reserve(reservation())
        disabled = _client(uri, signer, revocations=None)
        with pytest.raises(SpendDisabledError, match="spend is not configured"):
            await disabled.reserve(reservation(key="k2"))
        reading = await disabled.status("pool-a")
        settled = await disabled.settle(
            {
                "pool_id": "pool-a",
                "reservation_id": granted.response["reservation_id"],
                "usage_ref": "u-disabled",
                "amount": "1",
                "provenance": "billed",
                "final": True,
            }
        )
    assert isinstance(SpendDisabledError("x"), ValueError)
    assert len(_grants(spend)) == 1  # only the enabled client's grant
    assert reading["found"] is True and settled["settled"] is True


async def test_the_proxy_holds_answers_and_reports_only_a_lost_spend_result() -> None:
    """The lossy proxy the timing-free tests rely on: what it holds, drops and reports.

    Only the ``spend_result`` is held: an earlier hub frame reaches the client at once,
    and the held answer arrives only once released. A lost answer sets ``dropped``
    only when the dropped frame is the ``spend_result``, not on an earlier hub frame.
    """
    from websockets.asyncio.client import connect

    async def owner(connection: ServerConnection) -> None:
        await connection.recv()
        await connection.send(json.dumps({"type": "system", "message": "welcome"}))
        await connection.send(json.dumps({"type": "spend_result", "spend_result": {}}))

    async with serve(owner, "127.0.0.1", 0) as server:
        backend = f"ws://127.0.0.1:{next(iter(server.sockets)).getsockname()[1]}"
        async with lossy_proxy(backend, hold_replies=True) as proxy:
            async with connect(proxy.uri) as client:
                await client.send("request")
                # The owner's earlier frame is not held: it arrives before any release.
                first = await asyncio.wait_for(client.recv(), HANG_GUARD_SECONDS)
                assert json.loads(first)["type"] == "system"
                await proxy.replies_held.wait()
                pending = asyncio.ensure_future(client.recv())
                await asyncio.sleep(0)
                assert not pending.done()  # the spend_result is held in the proxy
                proxy.release_replies()
                assert json.loads(await pending)["type"] == "spend_result"

        async with lossy_proxy(backend, lose_replies=1) as proxy:
            async with connect(proxy.uri) as client:
                await client.send("request")
                await proxy.dropped(0).wait()
            assert not proxy.dropped(1).is_set()
