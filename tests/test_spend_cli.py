# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — `synapse-fleet spend` against a packaged pool owner hub over pinned TLS
"""A packaged owner hub runs ``--spend-ledger`` over mutual TLS; Fleet reserves via its config."""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from synapse_channel.core.spend_epoch import sign_owner_revocation
from synapse_channel.core.spend_ledger import SpendLedger

from licence_test_support import write_licence_material
from otel_test_support import running_hub, write_live_fleet_config
from spend_owner_support import (
    OPERATOR_KEY,
    OPERATOR_KEYS,
    enable_spend,
    ledger,
    owner_hub,
    pool,
    reservation,
    served,
    write_json,
)
from synapse_fleet import cli
from synapse_fleet.spend_revocations import RevocationStore

FOLLOWER = "fleet-otel-e2e"


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = cli.main(["spend", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_fleet_reserves_settles_and_fences_through_its_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hub_id = "hub-owner-spend"
    home = tmp_path / "owner-spend"
    home.mkdir(mode=0o700)
    ledger_path = home / "ledger.sqlite3"
    spend = SpendLedger(ledger_path, owner_hub_id=hub_id)
    spend.configure(
        pool(owner_hub_id=hub_id, grantees=[{"hub": FOLLOWER, "project": "PROJ"}]),
        now=datetime.now(UTC),
    )
    revocations = tmp_path / "revocations"
    with running_hub(tmp_path, hub_id, hub_arguments=("--spend-ledger", str(ledger_path))) as hub:
        config = write_live_fleet_config(tmp_path, state_dir=tmp_path / "state", hubs=(hub,))
        base = ["--config", str(config), "--peer", hub_id, "--timeout", "5"]
        request = write_json(tmp_path / "reserve.json", reservation())
        # A version-2 config has no spend section: spend is disabled, nothing is sent.
        code, out, err = _run(capsys, "reserve", *base, "--file", str(request))
        assert (code, out) == (2, "") and "spend is not configured" in err
        assert [e for e in spend.audit("pool-a") if e["kind"] == "grant"] == []
        enable_spend(config, revocations)
        code, out, _err = _run(capsys, "reserve", *base, "--file", str(request))
        assert code == 0
        granted = json.loads(out)
        assert granted["usable"] is True and granted["response"]["admitted"] is True

        too_big = write_json(tmp_path / "big.json", reservation(key="k2", upper_bound="99"))
        assert _run(capsys, "reserve", *base, "--file", str(too_big))[0] == 1

        settle = {
            "pool_id": "pool-a",
            "reservation_id": granted["response"]["reservation_id"],
            "usage_ref": "u1",
            "amount": "5",
            "provenance": "billed",
            "final": True,
        }
        code, out, _err = _run(
            capsys, "settle", *base, "--file", str(write_json(tmp_path / "s.json", settle))
        )
        assert code == 0 and json.loads(out)["settled"] is True
        refused_settle = write_json(tmp_path / "s2.json", {**settle, "usage_ref": "u2"})
        assert _run(capsys, "settle", *base, "--file", str(refused_settle))[0] == 1

        code, out, _err = _run(capsys, "status", *base, "--pool", "pool-a")
        reading = json.loads(out)
        assert code == 0 and reading["found"] is True
        assert (
            reading["status"]["headroom"]
            == spend.status("pool-a", now=datetime.now(UTC))["headroom"]
        )
        code, out, _err = _run(capsys, "status", *base, "--pool", "pool-z")
        assert (code, json.loads(out)) == (1, {"found": False})

        checkpoint = spend.checkpoint("pool-a")
        signed = sign_owner_revocation(
            {
                "pool_id": "pool-a",
                "revoked_epoch": 1,
                "new_epoch": 2,
                "new_owner_hub_id": "hub-successor",
                "ledger_sequence": checkpoint["sequence"],
                "ledger_digest": checkpoint["digest"],
                "attestation": "old_key_revoked",
                "cause": "rotating the owner",
                "issued_at": "2026-10-01T00:00:00Z",
            },
            OPERATOR_KEY,
            "operator-1",
        )
        signed_file = write_json(tmp_path / "signed.json", signed)
        store = ["--config", str(config)]
        code, out, _err = _run(capsys, "revocation", "add", *store, "--file", str(signed_file))
        assert code == 0 and json.loads(out)["revoked_epoch"] == 1
        code, out, _err = _run(capsys, "revocation", "list", *store)
        assert code == 0 and json.loads(out)["new_owner_hub_id"] == "hub-successor"
        fenced = write_json(tmp_path / "f.json", reservation(key="k3", upper_bound="1"))
        code, out, _err = _run(capsys, "reserve", *base, "--file", str(fenced))
        assert code == 1
        assert json.loads(out)["response"]["admitted"] is True  # granted, but fenced

        assert (
            _run(
                capsys,
                "reserve",
                "--config",
                str(config),
                "--peer",
                "nobody",
                "--file",
                str(request),
            )[0]
            == 2
        )
        assert _run(capsys, "reserve", *base[:4], "--timeout", "0", "--file", str(request))[0] == 2
        assert _run(capsys, "reserve", *base, "--file", str(tmp_path / "missing.json"))[0] == 2
        not_an_object = write_json(tmp_path / "list.json", ["not", "an", "object"])
        code, out, err = _run(capsys, "reserve", *base, "--file", str(not_an_object))
        assert (code, out) == (2, "") and "must hold a JSON object" in err

    code, _out, err = _run(capsys, "reserve", *base, "--attempts", "1", "--file", str(request))
    assert code == 2 and "did not answer" in err  # the owner hub has stopped
    code, _out, err = _run(capsys, "status", *base, "--attempts", "1", "--pool", "pool-a")
    assert code == 2 and "did not answer a status read" in err


def test_a_grant_is_usable_only_from_the_owner_the_revocations_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The configured peer id is the answering owner; an equivocation makes no grant usable."""
    hub_id = "hub-owner-epoch-2"
    home = tmp_path / "owner-spend"
    home.mkdir(mode=0o700)
    ledger_path = home / "ledger.sqlite3"
    SpendLedger(ledger_path, owner_hub_id=hub_id).configure(
        pool(owner_hub_id=hub_id, epoch=2, grantees=[{"hub": FOLLOWER, "project": "PROJ"}]),
        now=datetime.now(UTC),
    )

    def handed_to(owner: str) -> Path:
        body = {
            "pool_id": "pool-a",
            "revoked_epoch": 1,
            "new_epoch": 2,
            "new_owner_hub_id": owner,
            "ledger_sequence": 1,
            "ledger_digest": "d" * 64,
            "attestation": "host_retired",
            "cause": "the epoch-1 owner was retired",
            "issued_at": "2026-10-01T00:00:00Z",
        }
        signed = sign_owner_revocation(body, OPERATOR_KEY, "operator-1")
        return write_json(tmp_path / f"to-{owner}.json", signed)

    with running_hub(tmp_path, hub_id, hub_arguments=("--spend-ledger", str(ledger_path))) as hub:
        config = write_live_fleet_config(tmp_path, state_dir=tmp_path / "state", hubs=(hub,))
        enable_spend(config, tmp_path / "revocations")
        base = ["--config", str(config), "--peer", hub_id, "--timeout", "5"]
        add = ["revocation", "add", "--config", str(config), "--file"]
        assert _run(capsys, *add, str(handed_to(hub_id)))[0] == 0
        first = write_json(tmp_path / "r1.json", reservation(key="o1", upper_bound="1"))
        code, out, _err = _run(capsys, "reserve", *base, "--file", str(first))
        assert code == 0 and json.loads(out)["response"]["epoch"] == 2

        assert _run(capsys, *add, str(handed_to("hub-elsewhere")))[0] == 0  # an equivocation
        second = write_json(tmp_path / "r2.json", reservation(key="o2", upper_bound="1"))
        code, out, _err = _run(capsys, "reserve", *base, "--file", str(second))
        assert code == 1 and json.loads(out)["response"]["admitted"] is True


async def test_fleet_signs_with_its_identity_key_when_the_owner_is_behind_a_proxy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No peer ``trust``: plain ``ws://`` and the config's identity key, as behind a proxy."""
    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    licence = write_licence_material(tmp_path, hub_limit=2)
    async with served(hub) as uri:
        config = write_json(
            tmp_path / "fleet.json",
            {
                "version": 2,
                "local_id": "fleet-a",
                "state_dir": str(tmp_path / "state"),
                "licence_file": str(licence.licence_path),
                "licence_trust_store": str(licence.trust_path),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 10,
                    "max_peer_seconds": 5,
                },
                "peers": [{"id": "owner-hub", "uri": uri, "interval": 1, "limit": 10}],
                "identity": {
                    "key_file": str(tmp_path / "fleet-a-identity.pem"),
                    "key_id": "fleet-a-key",
                },
            },
        )
        enable_spend(config, tmp_path / "revocations")
        request = write_json(tmp_path / "reserve.json", reservation())
        code = await asyncio.to_thread(
            cli.main,
            [
                "spend",
                "reserve",
                "--config",
                str(config),
                "--peer",
                "owner-hub",
                "--file",
                str(request),
            ],
        )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["usable"] is True


async def test_a_revocation_delivered_while_the_reply_is_delayed_fences_the_grant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI reads the revocation store when it classifies, not before the request.

    The proxy holds the owner's answer: the grant is already committed when
    ``replies_held`` is set, the revocation is recorded then, and only afterwards is the
    answer released. No sleep decides the order.
    """
    from spend_owner_support import lossy_proxy

    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    licence = write_licence_material(tmp_path, hub_limit=2)
    store_dir = tmp_path / "revocations"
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
            "cause": "owner lost while a reply was in flight",
            "issued_at": "2026-10-01T00:00:00Z",
        },
        OPERATOR_KEY,
        "operator-1",
    )
    async with served(hub) as owner, lossy_proxy(owner, hold_replies=True) as proxy:
        config = write_json(
            tmp_path / "fleet.json",
            {
                "version": 2,
                "local_id": "fleet-a",
                "state_dir": str(tmp_path / "state"),
                "licence_file": str(licence.licence_path),
                "licence_trust_store": str(licence.trust_path),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 10,
                    "max_peer_seconds": 5,
                },
                "peers": [{"id": "owner-hub", "uri": proxy.uri, "interval": 1, "limit": 10}],
                "identity": {
                    "key_file": str(tmp_path / "fleet-a-identity.pem"),
                    "key_id": "fleet-a-key",
                },
            },
        )
        enable_spend(config, store_dir)
        request = write_json(tmp_path / "reserve.json", reservation())
        running = asyncio.create_task(
            asyncio.to_thread(
                cli.main,
                [
                    "spend",
                    "reserve",
                    "--config",
                    str(config),
                    "--peer",
                    "owner-hub",
                    "--file",
                    str(request),
                    "--timeout",
                    "10",
                ],
            )
        )
        await proxy.replies_held.wait()  # the grant is committed; its answer waits here
        assert [event["kind"] for event in spend.audit("pool-a")][-1] == "grant"
        RevocationStore(store_dir, keys=OPERATOR_KEYS).add(signed)
        proxy.release_replies()
        code = await running
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["response"]["admitted"] is True and out["usable"] is False
