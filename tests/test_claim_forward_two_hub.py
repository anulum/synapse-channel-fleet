# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live two-hub claim-forwarding acceptance
"""Exercise Fleet retry and lease caching across two live Core hubs."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import pytest
from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_claim_transport import (
    ClaimForwardError,
    ClaimForwardPeer,
    forward_claim,
)
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult
from synapse_channel.core.namespace_ownership import NamespaceOwnership
from synapse_channel.core.protocol import MessageType

from claim_forward_test_support import (
    ALICE as _ALICE,
)
from claim_forward_test_support import (
    BOB as _BOB,
)
from claim_forward_test_support import (
    CLI as _CLI,
)
from claim_forward_test_support import (
    EDGE as _EDGE,
)
from claim_forward_test_support import (
    NAMESPACE as _NAMESPACE,
)
from claim_forward_test_support import (
    OWNER as _OWNER,
)
from claim_forward_test_support import (
    TOKEN as _TOKEN,
)
from claim_forward_test_support import (
    claim as _claim,
)
from claim_forward_test_support import (
    connect_client as _connect,
)
from claim_forward_test_support import (
    owner_policy as _owner_policy,
)
from claim_forward_test_support import (
    read_until as _read_until,
)
from claim_forward_test_support import (
    running_hub as _running_hub,
)
from claim_forward_test_support import (
    send as _send,
)
from claim_forward_test_support import (
    write_peer_certificate as _write_peer_certificate,
)
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from synapse_fleet.claim_forward_cache import LeaseGrantCache
from synapse_fleet.claim_forward_protocol import ClaimForwardProtocolError
from synapse_fleet.claim_forward_transport import PeerClaimTransport
from synapse_fleet.claim_forwarding import ResilientClaimForwarder, RetryPolicy
from synapse_fleet.token_source import TokenFileSource


async def _run_fleet(*arguments: str) -> tuple[int, str, str]:
    """Run the real Fleet entry point without blocking either live hub."""
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "from synapse_fleet.cli import main; raise SystemExit(main())",
        *arguments,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=HANG_GUARD_SECONDS)
    return process.returncode or 0, stdout.decode("utf-8"), stderr.decode("utf-8")


async def test_live_two_hub_forwarding_is_lease_correct_and_bounded(tmp_path: Path) -> None:
    """Prove retries, exact dedupe, authority, release, expiry, and LRU bounds."""
    pin, certificate = _write_peer_certificate(tmp_path)
    token_path = tmp_path / "owner.token"
    token_path.write_text(_TOKEN, encoding="utf-8")
    token_path.chmod(0o600)
    owner = SynapseHub(
        hub_id=_OWNER,
        authenticator=TokenAuthenticator([_TOKEN]),
        namespace_ownership=NamespaceOwnership(owners={_NAMESPACE: _OWNER}, local_hub_id=_OWNER),
        multihub_serving_policy=_owner_policy(pin, certificate),
    )
    cache_clock = [time.time()]
    network_attempts = 0

    async with _running_hub(owner) as owner_uri:
        cli_state = tmp_path / "cli-state"
        licence = write_licence_material(tmp_path, hub_limit=2)
        config_path = tmp_path / "fleet.json"
        config_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "local_id": _CLI,
                    "state_dir": str(cli_state),
                    "licence_file": str(licence.licence_path),
                    "licence_trust_store": str(licence.trust_path),
                    "scheduler": {
                        "max_concurrency": 1,
                        "max_pages": 1,
                        "max_events": 1,
                        "max_peer_seconds": 1.0,
                    },
                    "peers": [
                        {
                            "id": _OWNER,
                            "uri": owner_uri,
                            "token_file": str(token_path),
                            "interval": 1.0,
                            "limit": 10,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        claim_path = tmp_path / "claim.json"
        claim_path.write_text('{"note":"real CLI"}', encoding="utf-8")
        code, stdout, stderr = await _run_fleet(
            "forward",
            "claim",
            "--config",
            str(config_path),
            "--peer",
            _OWNER,
            "--namespace",
            _NAMESPACE,
            "--claimant",
            f"{_NAMESPACE}/cli",
            "--task-id",
            "cli-task",
            "--claim-file",
            str(claim_path),
            "--json",
        )
        assert code == 0, stderr
        assert json.loads(stdout)["grant"]["task_id"] == "cli-task"
        assert _TOKEN not in stdout + stderr

        status_code, status_stdout, status_stderr = await _run_fleet(
            "forward",
            "status",
            "--state-dir",
            str(cli_state),
            "--json",
        )
        assert status_code == 0, status_stderr
        assert json.loads(status_stdout)["counters"] == {
            "forwarded": 1,
            "granted": 1,
            "denied": 0,
            "failed": 0,
            "retries": 0,
            "deduplicated": 0,
        }
        async with await _connect(owner_uri, f"{_NAMESPACE}/cli", token=_TOKEN) as cli_owner:
            await _send(
                cli_owner,
                sender=f"{_NAMESPACE}/cli",
                type=MessageType.RELEASE,
                task_id="cli-task",
            )
            await _read_until(cli_owner, MessageType.RELEASE_GRANTED)

        async def fail_first_network_attempt(
            request: ClaimForwardRequest, **kwargs: object
        ) -> ClaimForwardResult:
            nonlocal network_attempts
            network_attempts += 1
            if network_attempts == 1:
                raise ClaimForwardError("injected interrupted transport")
            return await forward_claim(request, **kwargs)

        transport = PeerClaimTransport(
            peer_id=_OWNER,
            uri=owner_uri,
            local_id=_EDGE,
            token_source=TokenFileSource(token_path, _OWNER),
            timeout=HANG_GUARD_SECONDS,
            core_forward=fail_first_network_attempt,
        )
        forwarder = ResilientClaimForwarder(
            forward=transport,
            policy=RetryPolicy(
                attempts=2,
                initial_backoff=0.001,
                factor=1.0,
                max_backoff=0.001,
            ),
            expected_owner_hub_id=_OWNER,
            cache=LeaseGrantCache(
                max_entries=2,
                max_ttl=300.0,
                clock=lambda: cache_clock[0],
            ),
        )

        async def forward_from_edge(
            request: ClaimForwardRequest,
            *,
            uri: str,
            local_id: str,
            token: str | None = None,
        ) -> ClaimForwardResult:
            assert (uri, local_id, token) == (owner_uri, _EDGE, None)
            return await forwarder.forward_claim(request)

        edge = SynapseHub(
            hub_id=_EDGE,
            namespace_ownership=NamespaceOwnership(owners={_NAMESPACE: _OWNER}, local_hub_id=_EDGE),
            claim_peers={_OWNER: ClaimForwardPeer(uri=owner_uri)},
            claim_forwarder=forward_from_edge,
        )
        async with _running_hub(edge) as edge_uri:
            async with await _connect(edge_uri, _ALICE) as alice:
                first = await _claim(alice, _ALICE, "t1", "first", MessageType.CLAIM_GRANTED)
                first_epoch = int(first["epoch"])
                assert network_attempts == 2
                assert forwarder.metrics.retries == 1

                exact_retry = await _claim(alice, _ALICE, "t1", "first", MessageType.CLAIM_GRANTED)
                assert int(exact_retry["epoch"]) == first_epoch
                assert network_attempts == 2

                async with await _connect(edge_uri, _BOB) as bob:
                    denial = await _claim(bob, _BOB, "t1", "competing", MessageType.CLAIM_DENIED)
                assert "already claimed" in str(denial["payload"])
                assert network_attempts == 3

                changed = await _claim(
                    alice, _ALICE, "t1", "changed body", MessageType.CLAIM_GRANTED
                )
                # Since Core 0.99.66 the owner renews a live holder's forwarded repeat as it
                # renews a direct one: a fresh epoch and a lease that does not end sooner.
                changed_epoch = int(changed["epoch"])
                assert changed_epoch > first_epoch
                assert float(changed["lease_expires_at"]) >= float(first["lease_expires_at"])
                assert network_attempts == 4

                async with await _connect(owner_uri, _ALICE, token=_TOKEN) as owner_client:
                    await _send(
                        owner_client,
                        sender=_ALICE,
                        type=MessageType.RELEASE,
                        task_id="t1",
                    )
                    await _read_until(owner_client, MessageType.RELEASE_GRANTED)
                assert forwarder.invalidate(_NAMESPACE, "t1", _ALICE) == 2

                after_release = await _claim(
                    alice, _ALICE, "t1", "first", MessageType.CLAIM_GRANTED
                )
                release_epoch = int(after_release["epoch"])
                assert release_epoch > changed_epoch
                assert network_attempts == 5

                old_expiry = float(after_release["lease_expires_at"])
                owner.state.claims["t1"].lease_expires_at = time.time() - 1.0
                cache_clock[0] = old_expiry + 0.000001
                await asyncio.sleep(0.01)
                after_expiry = await _claim(alice, _ALICE, "t1", "first", MessageType.CLAIM_GRANTED)
                assert int(after_expiry["epoch"]) > release_epoch
                assert network_attempts == 6

                for index in range(8):
                    await _claim(
                        alice,
                        _ALICE,
                        f"churn-{index}",
                        f"bounded-{index}",
                        MessageType.CLAIM_GRANTED,
                    )
                    assert forwarder.cache_size <= 2

    assert forwarder.metrics.to_dict() == {
        "forwarded": 13,
        "granted": 12,
        "denied": 1,
        "failed": 0,
        "retries": 1,
        "deduplicated": 1,
    }
    assert network_attempts == 14


@pytest.mark.parametrize("claimant", [_ALICE, None])
async def test_live_owner_release_fences_delayed_transport_result(
    tmp_path: Path, claimant: str | None
) -> None:
    pin, certificate = _write_peer_certificate(tmp_path)
    token_path = tmp_path / "owner.token"
    token_path.write_text(_TOKEN, encoding="utf-8")
    token_path.chmod(0o600)
    owner = SynapseHub(
        hub_id=_OWNER,
        authenticator=TokenAuthenticator([_TOKEN]),
        namespace_ownership=NamespaceOwnership(owners={_NAMESPACE: _OWNER}, local_hub_id=_OWNER),
        multihub_serving_policy=_owner_policy(pin, certificate),
    )
    received = asyncio.Event()
    deliver = asyncio.Event()
    results: list[ClaimForwardResult] = []
    async with _running_hub(owner) as owner_uri:
        transport = PeerClaimTransport(
            peer_id=_OWNER,
            uri=owner_uri,
            local_id=_EDGE,
            token_source=TokenFileSource(token_path, _OWNER),
            timeout=HANG_GUARD_SECONDS,
        )

        async def delayed_transport(request: ClaimForwardRequest) -> ClaimForwardResult:
            result = await transport(request)
            results.append(result)
            if len(results) == 1:
                received.set()
                await deliver.wait()
            return result

        forwarder = ResilientClaimForwarder(forward=delayed_transport, expected_owner_hub_id=_OWNER)
        request = ClaimForwardRequest(
            namespace=_NAMESPACE,
            claimant=_ALICE,
            task_id="delayed",
            claim={"task_id": "delayed", "ttl": 60.0, "note": "delayed result"},
        )
        old = asyncio.create_task(forwarder.forward_claim(request))
        try:
            await asyncio.wait_for(received.wait(), HANG_GUARD_SECONDS)
            assert results[0].granted
            async with await _connect(owner_uri, _ALICE, token=_TOKEN) as alice:
                await _send(alice, sender=_ALICE, type=MessageType.RELEASE, task_id="delayed")
                await _read_until(alice, MessageType.RELEASE_GRANTED)
            assert forwarder.invalidate(_NAMESPACE, "delayed", claimant) == 0
            async with await _connect(owner_uri, _BOB, token=_TOKEN) as bob:
                await _claim(bob, _BOB, "delayed", "new owner", MessageType.CLAIM_GRANTED)
                fresh = await asyncio.wait_for(forwarder.forward_claim(request), HANG_GUARD_SECONDS)
                assert not fresh.granted
                deliver.set()
                with pytest.raises(ClaimForwardProtocolError, match="invalidated"):
                    await asyncio.wait_for(old, 3)
                assert forwarder.cache_size == 0
                assert len(results) == 2
                await _send(bob, sender=_BOB, type=MessageType.RELEASE, task_id="delayed")
                await _read_until(bob, MessageType.RELEASE_GRANTED)
            forwarder.invalidate(_NAMESPACE, "delayed")
            reclaimed = await asyncio.wait_for(forwarder.forward_claim(request), HANG_GUARD_SECONDS)
            assert reclaimed.granted
            assert reclaimed.grant is not None and results[0].grant is not None
            assert int(reclaimed.grant["epoch"]) > int(results[0].grant["epoch"])
            assert len(results) == 3
            assert (await forwarder.forward_claim(request)) == reclaimed
            assert len(results) == 3
        finally:
            deliver.set()
            await asyncio.gather(old, return_exceptions=True)
