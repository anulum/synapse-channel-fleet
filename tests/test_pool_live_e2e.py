# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — `synapse-fleet pools --live` against a real Core pool owner
"""Mirrored adverts and a real owner hub: linked pools get its reading, others say why not."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from licence_test_support import write_licence_material
from pool_advert_support import advert
from spend_owner_support import FOLLOWER, OWNER, ledger, owner_hub, served
from synapse_fleet import cli
from synapse_fleet.peer_journal import PeerJournal


def _mirror(state: Path) -> None:
    """Mirror three of the owner's adverts: gpu-a and gpu-b linked, gpu-c not."""
    rows = [
        StoredEvent(
            seq=seq,
            ts=float(seq),
            kind=EventKind.ENTITLEMENT_ADVERT,
            payload={
                "advertiser": "OPS/owner",
                "advertiser_key_id": "owner-key",
                "hub_id": OWNER,
                "advert": advert(alias),
            },
        )
        for seq, alias in enumerate(("gpu-a", "gpu-b", "gpu-c"), start=1)
    ]
    PeerJournal(state).append_events(OWNER, rows)


def _config(tmp_path: Path, uri: str) -> Path:
    licence = write_licence_material(tmp_path, hub_limit=2)
    document: dict[str, Any] = {
        "version": 2,
        "local_id": FOLLOWER,
        "state_dir": str(tmp_path / "state"),
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [{"id": OWNER, "uri": uri, "interval": 1.0, "limit": 10}],
        "identity": {"key_file": str(tmp_path / "fleet-a-identity.pem"), "key_id": "fleet-a-key"},
        "pool_links": [
            {"peer": OWNER, "alias": "gpu-a", "pool": "pool-a"},
            {"peer": OWNER, "alias": "gpu-b", "pool": "pool-z"},
        ],
    }
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _pools(state: Path, *extra: str) -> list[str]:
    return ["pools", "--state-dir", str(state), "--max-age", "1e9", *extra]


def _live(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    options = cast("list[dict[str, Any]]", [*document["candidates"], *document["excluded"]])
    return {option["pool_alias"]: option["live"] for option in options}


async def test_linked_pools_get_the_owners_reading_and_the_rest_say_why_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    state = tmp_path / "state"
    _mirror(state)
    async with served(hub) as uri:
        config = _config(tmp_path, uri)
        live = _pools(state, "--live", "--config", str(config))
        code = await asyncio.to_thread(cli.main, [*live, "--json"])
        document = json.loads(capsys.readouterr().out)
        text_code = await asyncio.to_thread(cli.main, live)
        text = capsys.readouterr().out
    plain_code = cli.main([*_pools(state), "--json"])
    plain = json.loads(capsys.readouterr().out)
    down_code = await asyncio.to_thread(cli.main, [*live, "--json", "--attempts", "1"])
    down = json.loads(capsys.readouterr().out)

    assert code == text_code == plain_code == down_code == 0
    readings = _live(document)
    assert readings["gpu-a"]["state"] == "found"
    expected = spend.status("pool-a", now=datetime.now(UTC))["headroom"]
    assert readings["gpu-a"]["status"]["headroom"] == expected
    assert readings["gpu-b"] == {"state": "not_found", "pool_id": "pool-z"}
    assert readings["gpu-c"] == {"state": "not_linked"}
    assert f"gpu-a@{OWNER} live: headroom {expected} USD" in text
    assert f"gpu-c@{OWNER} live: not linked" in text
    # Without --live the document is unchanged: no live key, same ranking.
    assert all("live" not in option for option in [*plain["candidates"], *plain["excluded"]])
    assert [o["pool_alias"] for o in plain["candidates"]] == [
        o["pool_alias"] for o in document["candidates"]
    ]
    # An owner that does not answer is unavailable, never zero.
    unreachable = _live(down)["gpu-a"]
    assert unreachable["state"] == "unavailable"
    assert "did not answer a status read" in unreachable["reason"]
    assert "status" not in unreachable


def test_live_needs_a_config_a_licence_and_a_sane_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    _mirror(state)
    assert cli.main([*_pools(state), "--live"]) == 2
    assert "--live needs --config" in capsys.readouterr().err
    config = _config(tmp_path, "ws://127.0.0.1:1")
    assert cli.main([*_pools(state), "--live", "--config", str(config), "--attempts", "0"]) == 2
    assert "--attempts must be at least 1" in capsys.readouterr().err
    assert cli.main([*_pools(state), "--live", "--config", str(config), "--timeout", "0"]) == 2
    assert "--timeout must be a positive number" in capsys.readouterr().err
    (tmp_path / "fleet.licence.json").write_text("{}", encoding="utf-8")
    broken = json.loads(config.read_text(encoding="utf-8"))
    broken["licence_file"] = str(tmp_path / "fleet.licence.json")
    config.write_text(json.dumps(broken), encoding="utf-8")
    assert cli.main([*_pools(state), "--live", "--config", str(config)]) == 2


async def test_ops_live_reads_the_reservation_balance_of_each_linked_pool(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        config = _config(tmp_path, uri)
        code = await asyncio.to_thread(
            cli.main, ["ops", "--config", str(config), "--live", "--json"]
        )
        document = json.loads(capsys.readouterr().out)
    reservations = [c for c in document["checks"] if c["name"] == "reservation_balance"]
    expected = spend.status("pool-a", now=datetime.now(UTC))["headroom"]
    assert code == 1  # no daemon snapshot yet, so the total is not ok
    assert [(c["state"], c["peer_id"]) for c in reservations] == [("ok", OWNER), ("failed", OWNER)]
    assert reservations[0]["detail"] == f"pool pool-a: headroom {expected} USD"
    plain = cli.main(["ops", "--config", str(config), "--json"])
    without = json.loads(capsys.readouterr().out)
    assert plain == 1
    assert [c["state"] for c in without["checks"] if c["name"] == "reservation_balance"] == [
        "not_applicable"
    ]
    for bad in (["--attempts", "0"], ["--timeout", "0"]):
        assert cli.main(["ops", "--config", str(config), "--live", *bad]) == 2
    broken = json.loads(config.read_text(encoding="utf-8"))
    broken["licence_file"] = str(tmp_path / "missing.licence.json")
    config.write_text(json.dumps(broken), encoding="utf-8")
    assert cli.main(["ops", "--config", str(config), "--live"]) == 2


async def test_the_export_of_an_unreachable_owner_names_the_pool_but_not_its_endpoint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        config = _config(tmp_path, uri)
    export = tmp_path / "exports" / "ops.json"
    live = ["ops", "--config", str(config), "--live", "--attempts", "1"]
    code = await asyncio.to_thread(
        cli.main, [*live, "--json", "--export", str(export), "--source-id", "s1"]
    )
    printed = json.loads(capsys.readouterr().out)
    written = export.read_text(encoding="utf-8")
    exported = json.loads(written)
    host_port = uri.removeprefix("ws://")
    assert code == 1
    shown = [c["detail"] for c in printed["checks"] if c["name"] == "reservation_balance"]
    saved = [c["detail"] for c in exported["checks"] if c["name"] == "reservation_balance"]
    assert any(uri in detail for detail in shown)  # the operator's terminal keeps it
    assert saved[0] == "pool pool-a: the pool owner at '<uri>' did not answer a status read"
    assert uri not in written and host_port not in written


@pytest.mark.parametrize("key", [None, b"-----BEGIN PRIVATE KEY-----\nnot a key\n"])
def test_an_unusable_identity_key_is_a_configuration_refusal_before_any_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], key: bytes | None
) -> None:
    state = tmp_path / "state"
    _mirror(state)
    config = _config(tmp_path, "ws://127.0.0.1:1")
    key_file = tmp_path / "fleet-a-identity.pem"
    if key is not None:
        key_file.write_bytes(key)
        key_file.chmod(0o600)
    code = cli.main([*_pools(state), "--live", "--config", str(config), "--attempts", "1"])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.startswith("error: identity key_file is unusable")
    assert "not a key" not in captured.err and captured.out == ""


async def test_two_failing_pools_of_one_owner_are_two_conditions_that_recover_apart(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spend = ledger(tmp_path)
    hub, _signer = owner_hub(tmp_path, spend)
    async with served(hub) as uri:
        config = _config(tmp_path, uri)
        document = json.loads(config.read_text(encoding="utf-8"))
        document["pool_links"] = [
            {"peer": OWNER, "alias": "gpu-a", "pool": "pool-y"},
            {"peer": OWNER, "alias": "gpu-b", "pool": "pool-z"},
        ]
        config.write_text(json.dumps(document), encoding="utf-8")
        command = ["ops", "--config", str(config), "--live", "--json"]
        await asyncio.to_thread(cli.main, command)
        both = json.loads(capsys.readouterr().out)
        document["pool_links"][0]["pool"] = "pool-a"  # gpu-a now names a pool it can read
        config.write_text(json.dumps(document), encoding="utf-8")
        await asyncio.to_thread(cli.main, command)
        after = json.loads(capsys.readouterr().out)

    def keys(report: dict[str, Any]) -> dict[str, tuple[str, str | None]]:
        return {
            c["subject"]: (c["state"], c["alert_key"])
            for c in report["checks"]
            if c["name"] == "reservation_balance"
        }

    failing = keys(both)
    assert {state for state, _key in failing.values()} == {"failed"}
    assert failing["pool-y"][1] != failing["pool-z"][1]
    recovered = keys(after)
    assert recovered["pool-a"] == ("ok", None)
    assert recovered["pool-z"] == failing["pool-z"]
