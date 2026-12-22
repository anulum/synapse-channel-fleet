# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the two-hub spend evidence matrix on packaged hubs and real state
"""Two requesting identities against a packaged pool owner over mutual TLS, with persisted state.

The owner is a packaged ``synapse hub --spend-ledger`` process. The two requesting
identities ``fleet-a`` and ``fleet-b`` are Fleet :class:`ResilientSpendClient` instances
in this process, over the owner's pinned TLS with the client certificate its serving
policy grants; no follower hub or sync daemon process runs. Operator acts go through the
packaged ``synapse spend`` command against the same ledger file. Each test is one row of
the reviewed evidence matrix. Every status read checks ``settled + outstanding <=
hard_bound`` from the owner's own status; that bound governs new admissions, and an
overrun settlement or a lowered bound may exceed it until reconciled.
"""

import asyncio
import contextlib
import json
import os
import shutil
import signal
import subprocess
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.identity_keys import write_signing_key
from synapse_channel.core.spend_epoch import OwnerRevocation
from synapse_channel.core.spend_ledger import SpendLedger

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import ROOT, SYNAPSE_BIN, LiveHub, running_hub
from spend_owner_support import OPERATOR_KEY, OPERATOR_KEYS, pool, reservation, write_json
from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.pinned_transport import pinned_connector_from_pem
from synapse_fleet.spend_client import (
    ResilientSpendClient,
    SpendOwnerUnavailable,
    spend_connector,
)
from synapse_fleet.spend_revocations import RevocationStore

OWNER = "hub-owner"
HUBS = ("fleet-a", "fleet-b")
NOT_ADMITTED = {"admitted": False, "reason": "not-admitted"}
PATIENT = RetryPolicy(attempts=4, initial_backoff=0.05, max_backoff=0.2)


def _ledger(tmp_path: Path, owner: str = OWNER, **pool_overrides: Any) -> Path:
    home = tmp_path / f"{owner}-spend"
    home.mkdir(mode=0o700)
    path = home / "ledger.sqlite3"
    document = {
        "owner_hub_id": owner,
        "hard_bound": "100",
        "cost_basis": {"tax": "pre_tax", "fixed_fee": "1", "minimum_charge": "2"},
        "limits": {"max_depth": 3, "max_agents": 64, "max_wall_seconds": 3600},
        "grantees": [
            {"hub": "fleet-a", "project": "PROJ"},
            {"hub": "fleet-b", "project": "PROJ"},
            {"hub": "fleet-a", "project": "OTHER"},
        ],
    }
    document.update(pool_overrides)
    SpendLedger(path, owner_hub_id=owner).configure(pool(**document), now=datetime.now(UTC))
    return path


@contextlib.contextmanager
def _owner(tmp_path: Path, ledger_path: Path, name: str, hub_id: str = OWNER) -> Iterator[LiveHub]:
    run_dir = tmp_path / name
    run_dir.mkdir()
    with running_hub(
        run_dir, hub_id, hub_arguments=("--spend-ledger", str(ledger_path)), senders=HUBS
    ) as hub:
        yield hub


def _client(
    hub: LiveHub,
    local_id: str,
    *,
    retry: RetryPolicy = PATIENT,
    timeout: float = HANG_GUARD_SECONDS,
    revocations: Callable[[], Sequence[OwnerRevocation]] = tuple,
) -> ResilientSpendClient:
    connector = spend_connector(
        pinned_connector_from_pem(
            hub.ca_certificate.read_text(encoding="utf-8"),
            source=str(hub.ca_certificate),
            client_certificate_pem=hub.client_certificate.read_bytes(),
            client_key_pem=hub.client_key.read_bytes(),
        )
    )
    return ResilientSpendClient(
        uri=hub.uri,
        local_id=local_id,
        owner_hub_id=hub.hub_id,
        connector=connector,
        retry=retry,
        timeout=timeout,
        revocations=revocations,
    )


def _operator(*arguments: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(SYNAPSE_BIN), "spend", *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    return result


def _status(ledger_path: Path, owner: str = OWNER) -> dict[str, Any]:
    result = _operator(
        "status", "--ledger", str(ledger_path), "--hub-id", owner, "--pool", "pool-a"
    )
    assert result.returncode == 0, result.stderr
    status: dict[str, Any] = json.loads(result.stdout)
    assert Decimal(status["settled"]) + Decimal(status["outstanding"]) <= Decimal(
        status["hard_bound"]
    )
    return status


def _audit(ledger_path: Path, owner: str = OWNER) -> list[dict[str, Any]]:
    result = _operator("audit", "--ledger", str(ledger_path), "--hub-id", owner, "--pool", "pool-a")
    assert result.returncode == 0, result.stderr
    events: list[dict[str, Any]] = json.loads(result.stdout)
    return events


def _settlement(
    reservation_id: str, usage_ref: str, amount: str, *, final: bool
) -> dict[str, object]:
    return {
        "pool_id": "pool-a",
        "reservation_id": reservation_id,
        "usage_ref": usage_ref,
        "amount": amount,
        "provenance": "billed",
        "final": final,
    }


async def test_concurrent_grants_from_two_hubs_never_exceed_the_bound(tmp_path: Path) -> None:
    """Matrix: concurrent grants. 20 requests race for headroom that fits exactly 10."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "run") as hub:
        clients = {name: _client(hub, name) for name in HUBS}
        requests = [
            clients[HUBS[index % 2]].reserve(
                reservation(seat=f"PROJ/s{index}", key=f"k{index}", upper_bound="9")
            )
            for index in range(20)
        ]
        outcomes = await asyncio.gather(*requests)
    granted = [outcome for outcome in outcomes if outcome.admitted]
    assert len(granted) == 10  # each exposure is 9 + 1 fee
    assert all(outcome.response == NOT_ADMITTED for outcome in outcomes if not outcome.admitted)
    status = _status(ledger_path)
    assert (status["outstanding"], status["headroom"]) == ("100", "0")
    assert len([e for e in _audit(ledger_path) if e["kind"] == "grant"]) == 10


async def test_a_killed_owner_loses_no_committed_answer_and_restarts_consistent(
    tmp_path: Path,
) -> None:
    """Matrix: crash before and after commit. SIGKILL the owner during a burst of grants."""
    ledger_path = _ledger(tmp_path)
    seen: dict[int, Mapping[str, object] | None] = {}
    with _owner(tmp_path, ledger_path, "first") as hub:
        client = _client(hub, "fleet-a", retry=RetryPolicy(attempts=1), timeout=HANG_GUARD_SECONDS)

        async def one(index: int) -> None:
            try:
                seen[index] = (
                    await client.reserve(
                        reservation(seat=f"PROJ/c{index}", key=f"c{index}", upper_bound="2")
                    )
                ).response
            except SpendOwnerUnavailable:
                seen[index] = None

        burst = [asyncio.create_task(one(index)) for index in range(30)]
        await asyncio.sleep(0.15)
        os.kill(hub.pid, signal.SIGKILL)
        await asyncio.gather(*burst)
    assert any(answer is None for answer in seen.values()), "the kill landed too late"
    with _owner(tmp_path, ledger_path, "second") as hub:
        client = _client(hub, "fleet-a")
        replayed = {
            index: (
                await client.reserve(
                    reservation(seat=f"PROJ/c{index}", key=f"c{index}", upper_bound="2")
                )
            ).response
            for index in range(30)
        }
    for index, answer in seen.items():
        if answer is not None:
            assert replayed[index] == answer, "an answer given before the crash changed"
    grants = [e for e in _audit(ledger_path) if e["kind"] == "grant"]
    assert len(grants) == sum(1 for answer in replayed.values() if answer.get("admitted"))
    assert _status(ledger_path)["outstanding"] == str(3 * len(grants))


async def test_a_partitioned_owner_fails_closed_and_answers_again_after_heal(
    tmp_path: Path,
) -> None:
    """Matrix: partition and heal. No grant without the owner; its answers survive."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "before") as hub:
        before = await _client(hub, "fleet-b").reserve(reservation(key="p1"))
        stale_uri = hub
    with pytest.raises(SpendOwnerUnavailable):
        await _client(
            stale_uri, "fleet-b", retry=RetryPolicy(attempts=2, initial_backoff=0.01)
        ).reserve(reservation(key="p2"))
    with _owner(tmp_path, ledger_path, "after") as hub:
        client = _client(hub, "fleet-b")
        again = await client.reserve(reservation(key="p1"))
        fresh = await client.reserve(reservation(key="p2"))
    assert before.admitted and again.response == before.response
    assert fresh.admitted and fresh.response["reservation_id"] != before.response["reservation_id"]
    _status(ledger_path)


async def test_duplicate_and_reordered_settlements_are_applied_once(tmp_path: Path) -> None:
    """Matrix: duplicate and reordered settlement, including a concurrent duplicate."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "run") as hub:
        a, b = _client(hub, "fleet-a"), _client(hub, "fleet-b")
        grant = (await a.reserve(reservation(upper_bound="20"))).response
        rid = str(grant["reservation_id"])
        second = await a.settle(_settlement(rid, "u2", "5", final=False))
        first = await a.settle(_settlement(rid, "u1", "3", final=False))
        twins = await asyncio.gather(
            a.settle(_settlement(rid, "u2", "5", final=False)),
            a.settle(_settlement(rid, "u2", "5", final=False)),
        )
        stranger = await b.settle(_settlement(rid, "u9", "1", final=False))
        final = await a.settle(_settlement(rid, "u3", "7", final=True))
        after_close = await a.settle(_settlement(rid, "u4", "1", final=False))
    assert second["settled"] and first["settled"] and final["settled"]
    assert list(twins) == [second, second]
    assert stranger == {"settled": False, "reason": "not-admitted"}
    assert after_close == {"settled": False, "reason": "not-admitted"}
    settlements = [e for e in _audit(ledger_path) if e["kind"] == "settlement"]
    assert sorted(e["body"]["usage_ref"] for e in settlements) == ["u1", "u2", "u3"]
    status = _status(ledger_path)
    assert (status["settled"], status["outstanding"]) == ("15", "0")


async def test_an_overrun_and_an_unresolved_grant_hold_the_bound_until_reconciled(
    tmp_path: Path,
) -> None:
    """Matrix: provider overrun and unresolved cancellation; expiry never frees headroom."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "run") as hub:
        client = _client(hub, "fleet-a")
        over = (await client.reserve(reservation(key="o1", upper_bound="5"))).response
        overrun = await client.settle(
            _settlement(str(over["reservation_id"]), "u1", "12", final=True)
        )
        blocked = await client.reserve(reservation(key="o2", upper_bound="1"))
        reconcile = write_json(
            tmp_path / "reconcile.json",
            {
                "pool_id": "pool-a",
                "reservation_id": over["reservation_id"],
                "amount": "12",
                "evidence_ref": "invoice-9",
                "cause": "provider invoice for the overrun",
            },
        )
        done = _operator(
            "reconcile", "--ledger", str(ledger_path), "--hub-id", OWNER, "--file", str(reconcile)
        )
        unblocked = await client.reserve(reservation(key="o3", upper_bound="1"))
        lingering = (
            await client.reserve(
                reservation(seat="PROJ/bob", key="o4", upper_bound="40", wall_seconds=1)
            )
        ).response
        await asyncio.sleep(1.5)  # the grant expires without any settlement
    assert overrun["overrun"] is True
    assert blocked.response == NOT_ADMITTED
    assert done.returncode == 0, done.stderr
    assert unblocked.admitted and lingering["admitted"]
    status = _status(ledger_path)
    assert Decimal(status["outstanding"]) >= Decimal("41")  # the expired grant still counts
    close = write_json(
        tmp_path / "close.json",
        {
            "pool_id": "pool-a",
            "reservation_id": lingering["reservation_id"],
            "amount": "0",
            "evidence_ref": "call-cancelled",
            "cause": "cancelled before any charge",
        },
    )
    assert (
        _operator(
            "reconcile", "--ledger", str(ledger_path), "--hub-id", OWNER, "--file", str(close)
        ).returncode
        == 0
    )
    assert Decimal(_status(ledger_path)["outstanding"]) == Decimal(status["outstanding"]) - 41


async def test_every_refusal_looks_the_same_to_the_requester(tmp_path: Path) -> None:
    """Matrix: bound, tax basis, unit, price, depth, project, unknown pool and a foreign hub."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "run") as hub:
        a = _client(hub, "fleet-a")
        foreign = _client(hub, "fleet-z", retry=RetryPolicy(attempts=1))
        changes: tuple[dict[str, object], ...] = (
            {"upper_bound": "200"},
            {"tax": "post_tax"},
            {"unit": "EUR"},
            {"price_revision": "price-9"},
            {"depth": 9},
            {"project": "SECRET"},
            {"pool_id": "pool-z"},
        )
        answers = [
            (await a.reserve(reservation(key=f"r{index}", **change))).response
            for index, change in enumerate(changes)
        ]
        try:
            foreign_answer = (await foreign.reserve(reservation(key="z1"))).response
        except SpendOwnerUnavailable:
            foreign_answer = None  # the owner closed an unregistered sender's socket
    assert all(
        json.dumps(answer, sort_keys=True) == json.dumps(NOT_ADMITTED, sort_keys=True)
        for answer in answers
    )
    assert foreign_answer in (None, NOT_ADMITTED)
    # Core 0.99.71 refuses an unknown pool and a caller the pool does not grant without
    # writing a ledger row; the hub counts them in memory (``spend_unrecorded_refusals``).
    # The requester's answer above is the same either way.
    reasons = [e["body"]["reason"] for e in _audit(ledger_path) if e["kind"] == "refusal"]
    assert reasons == [
        "bound_exceeded",
        "tax_basis_mismatch",
        "unit_mismatch",
        "price_revision_mismatch",
        "depth_exceeded",
    ]


async def test_one_account_shared_across_projects_has_one_bound(tmp_path: Path) -> None:
    """Matrix: shared account across projects draws on one hard bound."""
    ledger_path = _ledger(tmp_path)
    with _owner(tmp_path, ledger_path, "run") as hub:
        a = _client(hub, "fleet-a")
        outcomes = await asyncio.gather(
            *(
                a.reserve(
                    reservation(
                        project=("PROJ", "OTHER")[index % 2],
                        seat=f"{('PROJ', 'OTHER')[index % 2]}/s{index}",
                        key=f"x{index}",
                        upper_bound="9",
                    )
                )
                for index in range(14)
            )
        )
    assert sum(outcome.admitted for outcome in outcomes) == 10
    assert _status(ledger_path)["headroom"] == "0"


async def test_a_failed_owner_is_fenced_and_its_pool_continues_on_a_new_owner(
    tmp_path: Path,
) -> None:
    """Matrix: stale epoch. Operator failover; the old epoch is fenced everywhere."""
    old_ledger = _ledger(
        tmp_path, revocation_keys=[{"key_id": k, "public_key": v} for k, v in OPERATOR_KEYS.items()]
    )
    with _owner(tmp_path, old_ledger, "old") as hub:
        prior = (
            await _client(hub, "fleet-a").reserve(reservation(key="e1", upper_bound="40"))
        ).response
    checkpoint = _operator(
        "checkpoint", "--ledger", str(old_ledger), "--hub-id", OWNER, "--pool", "pool-a"
    )
    point = json.loads(checkpoint.stdout)
    key_file = tmp_path / "operator.pem"
    write_signing_key(key_file, OPERATOR_KEY)
    body = write_json(
        tmp_path / "body.json",
        {
            "pool_id": "pool-a",
            "revoked_epoch": 1,
            "new_epoch": 2,
            "new_owner_hub_id": "hub-owner-2",
            "ledger_sequence": point["sequence"],
            "ledger_digest": point["digest"],
            "attestation": "host_retired",
            "cause": "owner host retired",
            "issued_at": "2026-10-01T00:00:00Z",
        },
    )
    signed = _operator(
        "sign-revocation", "--key", str(key_file), "--key-id", "operator-1", "--file", str(body)
    )
    assert signed.returncode == 0, signed.stderr
    signed_file = write_json(tmp_path / "signed.json", json.loads(signed.stdout))
    new_home = tmp_path / "hub-owner-2-spend"
    new_home.mkdir(mode=0o700)
    new_ledger = new_home / "ledger.sqlite3"
    shutil.copy2(old_ledger, new_ledger)
    over = _operator(
        "fail-over",
        "--ledger",
        str(new_ledger),
        "--hub-id",
        "hub-owner-2",
        "--pool",
        "pool-a",
        "--file",
        str(signed_file),
    )
    assert over.returncode == 0, over.stderr
    fenced = _operator(
        "record-revocation",
        "--ledger",
        str(old_ledger),
        "--hub-id",
        OWNER,
        "--pool",
        "pool-a",
        "--file",
        str(signed_file),
    )
    assert fenced.returncode == 0, fenced.stderr

    store_dir = tmp_path / "revocations"
    store_dir.mkdir(mode=0o700)
    store = RevocationStore(store_dir, keys=OPERATOR_KEYS)
    store.add(json.loads(signed.stdout))
    with _owner(tmp_path, new_ledger, "new", hub_id="hub-owner-2") as hub:
        client = _client(hub, "fleet-a", revocations=store.load)
        fresh = await client.reserve(reservation(key="e2", upper_bound="40"))
        too_much = await client.reserve(reservation(key="e3", upper_bound="20"))
        settled = await client.settle(
            _settlement(str(prior["reservation_id"]), "u1", "30", final=True)
        )
    with _owner(tmp_path, old_ledger, "old-back") as hub:
        stale = await _client(hub, "fleet-a").reserve(reservation(key="e4", upper_bound="1"))
    assert fresh.admitted and fresh.usable and fresh.response["epoch"] == 2
    assert too_much.response == NOT_ADMITTED  # the old epoch's 41 still counts
    assert settled["settled"] is True  # an old-epoch grant still settles on the new owner
    assert stale.response == NOT_ADMITTED
    assert "epoch_revoked" in [
        e["body"]["reason"] for e in _audit(old_ledger) if e["kind"] == "refusal"
    ]
    _status(new_ledger, owner="hub-owner-2")


def test_the_requester_sends_no_clock(tmp_path: Path) -> None:
    """Matrix: clock skew. A request carries no time; only the owner's clock decides expiry."""
    assert not any("time" in name or name.endswith("_at") for name in reservation())
    ledger_path = _ledger(tmp_path)
    owner = SpendLedger(ledger_path, owner_hub_id=OWNER)
    now = datetime.now(UTC)
    grant = owner.reserve("fleet-a", reservation(wall_seconds=60), now=now)
    expires = datetime.fromisoformat(str(grant["expires_at"]))
    assert abs((expires - now).total_seconds() - 60) < 1
