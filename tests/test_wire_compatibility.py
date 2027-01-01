# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for observed Core wire compatibility
"""Core negotiation capture, status decoding, freshness, and terminal rendering."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import cast

import pytest
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.multihub_wire import LogSnapshot, encode_log_snapshot
from synapse_channel.core.protocol import (
    WIRE_PROTOCOL_VERSION,
    MessageType,
    ProtocolNegotiation,
    build_envelope,
    negotiate_protocol_version,
)
from websockets.asyncio.server import ServerConnection
from websockets.asyncio.server import serve as ws_serve

from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.wire_compatibility import (
    MAX_WIRE_WARNING_CHARS,
    WireCompatibility,
    capture_or_retain_wire_compatibility,
    capture_wire_compatibility,
    parse_wire_compatibility,
    recorded_wire_compatibilities,
    render_wire_compatibility,
    wire_compatibility_warnings,
)


class _NegotiatedFetcher:
    def __init__(self, negotiation: ProtocolNegotiation | str | None) -> None:
        self.last_protocol_negotiation = negotiation


def test_observation_serialises_bounds_warning_and_reports_age() -> None:
    observation = WireCompatibility(
        local_version=2,
        peer_version=1,
        effective_version=1,
        warning="x" * (MAX_WIRE_WARNING_CHARS + 50),
        observed_at=100,
    )

    assert observation.to_dict() == {
        "local_version": 2,
        "peer_version": 1,
        "effective_version": 1,
        "warning": "x" * MAX_WIRE_WARNING_CHARS,
        "observed_at": 100.0,
    }
    assert observation.age_seconds(112.5) == 12.5
    assert observation.age_seconds(90.0) == 0.0


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("local_version", True, "local_version"),
        ("local_version", "2", "local_version"),
        ("peer_version", False, "peer_version"),
        ("peer_version", "1", "peer_version"),
        ("effective_version", True, "effective_version"),
        ("effective_version", 1.0, "effective_version"),
        ("local_version", 0, "local_version must be at least 1"),
        ("peer_version", 0, "peer_version must be at least 1"),
        ("peer_version", -1, "peer_version must be at least 1"),
        ("effective_version", 0, "effective_version must be at least 1"),
        ("warning", 3, "warning"),
        ("observed_at", True, "observed_at"),
        ("observed_at", "now", "observed_at"),
        ("observed_at", float("nan"), "observed_at"),
        ("observed_at", 10**400, "observed_at"),
    ],
)
def test_observation_rejects_malformed_fields(field: str, value: object, match: str) -> None:
    values: dict[str, object] = {
        "local_version": 2,
        "peer_version": None,
        "effective_version": 1,
        "warning": None,
        "observed_at": 100.0,
    }
    values[field] = value
    with pytest.raises(ValueError, match=match):
        cast(Callable[..., WireCompatibility], WireCompatibility)(**values)


@pytest.mark.parametrize("now", [True, "later", float("inf"), 10**400])
def test_age_rejects_a_non_finite_or_non_numeric_clock(now: object) -> None:
    observation = WireCompatibility(2, 2, 2, None, 100.0)
    with raises_for_invalid_argument(
        ValueError, match="age clock", untyped=not isinstance(now, (int, float))
    ):
        observation.age_seconds(cast(float, now))


@pytest.mark.parametrize("peer_version", [2, None, 1, 3])
def test_capture_copies_each_core_negotiate_down_result(peer_version: int | None) -> None:
    negotiation = negotiate_protocol_version(peer_version)
    observation = capture_wire_compatibility(_NegotiatedFetcher(negotiation), 500.0)

    assert observation is not None
    assert observation.local_version == negotiation.local_version
    assert observation.peer_version == negotiation.peer_version
    assert observation.effective_version == negotiation.effective_version
    assert observation.warning == negotiation.warning
    assert observation.observed_at == 500.0


def test_capture_ignores_absent_invalid_and_malformed_core_results() -> None:
    assert capture_wire_compatibility(object(), 1.0) is None
    assert capture_wire_compatibility(_NegotiatedFetcher("version 2"), 1.0) is None
    malformed = ProtocolNegotiation(True, None, 1, None)
    assert capture_wire_compatibility(_NegotiatedFetcher(malformed), 1.0) is None


def test_current_wire_observation_replaces_or_retains_the_previous_value() -> None:
    local = WIRE_PROTOCOL_VERSION
    previous = WireCompatibility(local, 1, 1, "older", 10.0)
    current = capture_or_retain_wire_compatibility(
        _NegotiatedFetcher(negotiate_protocol_version(local)), 20.0, previous
    )

    assert current == WireCompatibility(local, local, local, None, 20.0)
    assert capture_or_retain_wire_compatibility(object(), 30.0, previous) is previous
    assert capture_or_retain_wire_compatibility(object(), 30.0, None) is None


@pytest.mark.parametrize(
    ("peer_version", "effective_version", "warning_fragment"),
    [
        (WIRE_PROTOCOL_VERSION, WIRE_PROTOCOL_VERSION, None),
        (None, 1, "did not advertise"),
        (WIRE_PROTOCOL_VERSION - 1, WIRE_PROTOCOL_VERSION - 1, "older than local"),
        (WIRE_PROTOCOL_VERSION + 1, WIRE_PROTOCOL_VERSION, "newer than local"),
    ],
)
async def test_real_websocket_fetch_captures_each_wire_relation(
    peer_version: int | None, effective_version: int, warning_fragment: str | None
) -> None:
    async def handler(websocket: ServerConnection) -> None:
        request = json.loads(await websocket.recv())
        welcome = build_envelope(
            "syn-peer",
            MessageType.WELCOME,
            target="self",
            now=100.0,
        )
        if peer_version is not None:
            welcome["protocol_version"] = peer_version
        await websocket.send(json.dumps(welcome))
        snapshot = encode_log_snapshot(
            LogSnapshot(events=(), next_cursor=request["after_seq"], log_end_seq=0)
        )
        await websocket.send(
            json.dumps(
                build_envelope(
                    "syn-peer",
                    MessageType.MULTIHUB_LOG_SNAPSHOT,
                    target="fleet-a",
                    **snapshot,
                )
            )
        )

    server = await ws_serve(handler, "127.0.0.1", 0)
    try:
        port = server.sockets[0].getsockname()[1]
        fetcher = network_fetcher(f"ws://127.0.0.1:{port}", local_id="fleet-a")

        assert list(await fetcher(0)) == []
        observation = capture_wire_compatibility(fetcher, 120.0)
    finally:
        server.close()
        await server.wait_closed()

    assert observation is not None
    assert observation.local_version == WIRE_PROTOCOL_VERSION
    assert observation.peer_version == peer_version
    assert observation.effective_version == effective_version
    if warning_fragment is None:
        assert observation.warning is None
    else:
        assert observation.warning is not None
        assert warning_fragment in observation.warning


def test_parse_round_trips_a_json_compatibility_object() -> None:
    payload = {
        "local_version": 2,
        "peer_version": None,
        "effective_version": 1,
        "warning": "peer did not advertise a wire protocol version",
        "observed_at": 250,
    }
    observation = parse_wire_compatibility(payload)

    assert observation is not None
    assert observation.to_dict() == {**payload, "observed_at": 250.0}


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"local_version": True, "peer_version": 1, "effective_version": 1, "observed_at": 1},
        {"local_version": 2, "peer_version": False, "effective_version": 1, "observed_at": 1},
        {"local_version": 2, "peer_version": "1", "effective_version": 1, "observed_at": 1},
        {"local_version": 2, "peer_version": 1, "effective_version": True, "observed_at": 1},
        {
            "local_version": 2,
            "peer_version": 1,
            "effective_version": 1,
            "warning": 9,
            "observed_at": 1,
        },
        {"local_version": 2, "peer_version": 1, "effective_version": 1, "observed_at": True},
        {"local_version": 2, "peer_version": 0, "effective_version": 0, "observed_at": 1},
        {"local_version": 2, "peer_version": -1, "effective_version": 1, "observed_at": 1},
        {"local_version": 0, "peer_version": 1, "effective_version": 1, "observed_at": 1},
        {"local_version": 2, "peer_version": 1, "effective_version": 0, "observed_at": 1},
        {"local_version": 2, "peer_version": 1, "effective_version": 1, "observed_at": "1"},
        {
            "local_version": 2,
            "peer_version": 1,
            "effective_version": 1,
            "observed_at": float("nan"),
        },
        {"local_version": 2, "peer_version": 1, "effective_version": 1, "observed_at": 10**400},
    ],
)
def test_parse_treats_old_or_malformed_status_as_unobserved(payload: object) -> None:
    assert parse_wire_compatibility(payload) is None


def test_recorded_status_extraction_ignores_legacy_and_malformed_peers() -> None:
    valid = WireCompatibility(2, 2, 2, None, 50.0)
    peers = [
        None,
        {"peer_id": 7, "wire_compatibility": valid.to_dict()},
        {"peer_id": "bad", "wire_compatibility": {"local_version": "two"}},
        {"peer_id": "hub-b", "wire_compatibility": valid.to_dict()},
    ]

    assert recorded_wire_compatibilities(None) == {}
    assert recorded_wire_compatibilities({"peers": "old"}) == {}
    assert recorded_wire_compatibilities({"peers": peers}) == {"hub-b": valid}


def test_warning_adapter_prefixes_only_core_version_warnings() -> None:
    matching = WireCompatibility(2, 2, 2, None, 50.0)
    older = WireCompatibility(2, 1, 1, "older than local", 50.0)

    assert wire_compatibility_warnings(None) == ()
    assert wire_compatibility_warnings(matching) == ()
    assert wire_compatibility_warnings(older) == ("wire compatibility: older than local",)


def test_terminal_rendering_labels_numeric_and_legacy_peers_with_age() -> None:
    matching = WireCompatibility(2, 2, 2, None, 100.0)
    legacy = WireCompatibility(2, None, 1, "compatibility version 1", 90.0)

    assert render_wire_compatibility(None, now=120.0) == ""
    assert render_wire_compatibility(matching, now=120.0) == (
        " wire=local:2/peer:2/effective:2 age=20s"
    )
    assert render_wire_compatibility(legacy, now=120.0) == (
        " wire=local:2/peer:legacy/effective:1 age=30s"
    )
