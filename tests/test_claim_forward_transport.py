# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — per-peer claim transport tests
"""Prove live credential reads and cause-free transport redaction."""

import pytest
from synapse_channel.core.multihub_claim_transport import ClaimForwardError
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.claim_forward_transport import PeerClaimTransport
from synapse_fleet.token_source import TokenFileSource, TokenSourceError


def _request():
    return ClaimForwardRequest(
        namespace="PROJ",
        claimant="alice",
        task_id="t1",
        claim={"task_id": "t1"},
    )


def _result(detail="granted", grant=None):
    return ClaimForwardResult(
        granted=True,
        task_id="t1",
        namespace="PROJ",
        owner_hub_id="owner",
        detail=detail,
        grant=grant or {"task_id": "t1", "owner": "alice", "lease_expires_at": 2000.0},
    )


def _source(tmp_path, token="token-one"):
    path = tmp_path / "owner.token"
    path.write_text(token, encoding="utf-8")
    path.chmod(0o600)
    return path, TokenFileSource(path, "owner")


async def test_transport_reads_the_current_token_on_every_attempt(tmp_path):
    path, source = _source(tmp_path)
    calls = []

    async def core(request, **kwargs):
        calls.append((request, kwargs))
        return _result()

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner:8876",
        local_id="edge",
        token_source=source,
        timeout=HANG_GUARD_SECONDS,
        core_forward=core,
    )
    await transport(_request())
    path.write_text("token-two", encoding="utf-8")
    path.chmod(0o600)
    await transport(_request())

    assert [call[1]["token"] for call in calls] == ["token-one", "token-two"]
    assert calls[0][1] == {
        "uri": "ws://owner:8876",
        "local_id": "edge",
        "token": "token-one",
        "timeout": HANG_GUARD_SECONDS,
    }
    assert "token-one" not in repr(transport)
    assert "owner.token" not in repr(transport)


async def test_reflected_transport_error_is_redacted_without_context(tmp_path):
    _path, source = _source(tmp_path, "TOP-SECRET")

    async def core(_request, **_kwargs):
        raise ClaimForwardError("owner reflected TOP-SECRET") from RuntimeError("TOP-SECRET")

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        token_source=source,
        core_forward=core,
    )
    with pytest.raises(ClaimForwardError) as failure:
        await transport(_request())

    assert "TOP-SECRET" not in str(failure.value)
    assert failure.value.__cause__ is None
    assert failure.value.__context__ is None


@pytest.mark.parametrize(
    "result",
    [
        _result(detail="credential=TOP-SECRET"),
        _result(grant={"task_id": "t1", "owner": "TOP-SECRET", "items": ["safe"]}),
        _result(grant={"task_id": "t1", "owner": "alice", "nested": {"k": "TOP-SECRET"}}),
    ],
)
async def test_owner_verdict_cannot_reflect_the_active_credential(tmp_path, result):
    _path, source = _source(tmp_path, "TOP-SECRET")

    async def core(_request, **_kwargs):
        return result

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        token_source=source,
        core_forward=core,
    )
    with pytest.raises(ClaimForwardError) as failure:
        await transport(_request())

    assert "TOP-SECRET" not in str(failure.value)
    assert failure.value.__context__ is None


async def test_cyclic_owner_metadata_is_scanned_without_recursion(tmp_path):
    _path, source = _source(tmp_path, "TOP-SECRET")
    list_cycle = []
    list_cycle.append(list_cycle)
    mapping_cycle = {}
    mapping_cycle["self"] = mapping_cycle

    async def core(_request, **_kwargs):
        return _result(
            grant={
                "task_id": "t1",
                "owner": "alice",
                "lease_expires_at": 2000.0,
                "list_cycle": list_cycle,
                "mapping_cycle": mapping_cycle,
            }
        )

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        token_source=source,
        core_forward=core,
    )
    result = await transport(_request())

    assert result.grant is not None
    assert result.grant["list_cycle"] is list_cycle
    assert result.grant["mapping_cycle"] is mapping_cycle


async def test_open_peer_preserves_claim_forward_error():
    expected = ClaimForwardError("unreachable")

    async def core(_request, **_kwargs):
        raise expected

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        core_forward=core,
    )
    with pytest.raises(ClaimForwardError) as failure:
        await transport(_request())
    assert failure.value is expected


async def test_unexpected_transport_exception_is_normalised_without_context():
    async def core(_request, **_kwargs):
        raise OSError("socket broke")

    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        core_forward=core,
    )
    with pytest.raises(ClaimForwardError, match="OSError: socket broke") as failure:
        await transport(_request())
    assert failure.value.__context__ is None


async def test_missing_token_and_invalid_timeout_fail_before_network(tmp_path):
    transport = PeerClaimTransport(
        peer_id="owner",
        uri="ws://owner",
        local_id="edge",
        token_source=TokenFileSource(tmp_path / "missing", "owner"),
    )
    with pytest.raises(TokenSourceError, match="unavailable"):
        await transport(_request())

    for value in (0.0, float("nan"), 10**400, True):
        with pytest.raises(ValueError, match="timeout"):
            PeerClaimTransport(
                peer_id="owner",
                uri="ws://owner",
                local_id="edge",
                timeout=value,
            )
