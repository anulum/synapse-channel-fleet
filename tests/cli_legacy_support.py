# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Shared scenario fixtures for the retained operator CLI regressions."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import NotRequired, TypedDict

import pytest
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent

from licence_test_support import write_licence_material
from synapse_fleet import peer_transport_selection
from synapse_fleet.sync_daemon import AsyncSleeper, SyncDaemon


class TransportState(TypedDict):
    """Recorded inputs and responses of the existing transport fixture."""

    events: list[StoredEvent]
    calls: list[int]
    target: NotRequired[dict[str, str | int | None]]


def _event(seq: int) -> StoredEvent:
    """Create one ordered task update with a deterministic timestamp."""
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


def _licence_args(tmp_path: Path, *, hub_limit: int = 8) -> list[str]:
    """Issue scoped test material and return the paired CLI licence flags."""
    material = write_licence_material(tmp_path, hub_limit=hub_limit)
    return [
        "--licence-file",
        str(material.licence_path),
        "--licence-trust-store",
        str(material.trust_path),
    ]


@pytest.fixture()
def fake_transport(monkeypatch: pytest.MonkeyPatch) -> TransportState:
    """Capture requested peers and serve only events beyond their cursors."""
    served: TransportState = {"events": [_event(1), _event(2)], "calls": []}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""
        served["target"] = {"uri": uri, "local_id": local_id, "token": token, "limit": limit}

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            served["calls"].append(after_seq)
            return [e for e in served["events"] if e.seq > after_seq][: limit or 500]

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    return served


class _CapturingDaemon(SyncDaemon):
    """Daemon double recording every argument ``_run_daemon`` forwards.

    The signature mirrors :meth:`synapse_fleet.sync_daemon.SyncDaemon.run`
    exactly. Accepting the real keywords rather than a subset is what makes a
    future production signature change fail these tests instead of silently
    passing an unexercised call.
    """

    def __init__(self) -> None:
        """Initialise captured run arguments without starting transport or state."""
        self.stop: Callable[[], bool] | None = None
        self.state_dir: str | None = None
        self.sleeper: AsyncSleeper | None = None
        self.observed_export_file: str | None = None
        self.observed_source_id: str | None = None
        self.metrics_bind: str | None = None

    async def replay(self) -> None:
        """Leave replay to the real-daemon process tests."""
        return None

    async def run(
        self,
        *,
        state_dir: str,
        stop: Callable[[], bool],
        sleeper: AsyncSleeper,
        observed_export_file: str | None = None,
        observed_source_id: str | None = None,
        metrics_bind: str | None = None,
    ) -> None:
        """Capture the complete production run contract for wiring assertions."""
        self.stop = stop
        self.state_dir = state_dir
        self.sleeper = sleeper
        self.observed_export_file = observed_export_file
        self.observed_source_id = observed_source_id
        self.metrics_bind = metrics_bind


def _fed_store(
    tmp_path: Path,
    *,
    pins: tuple[str, ...] = ("sha256:old",),
    keys: tuple[str, ...] = ("k-old",),
    revoked: bool = False,
) -> Path:
    """Save an actual scoped federation record with operator provenance."""
    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    record = FederationRecord(
        peer=FederationPeer(
            domain_id="hub-b",
            namespaces=frozenset({"PROJ"}),
            certificate_pins=frozenset(pins),
            signing_key_ids=frozenset(keys),
            scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
            revoked=revoked,
        ),
        provenance=PeerProvenance(source="op", imported_at=1.0, confirmed_by="ops"),
    )
    path = tmp_path / "fed.json"
    save_store(path, [record])
    return path


def _pinned_setup(
    tmp_path: Path,
    *,
    expires_at: float | None = None,
    peer_id: str = "hub-b",
    domain_id: str = "hub-b",
) -> tuple[Path, Path, Path]:
    """Build a matching certificate, federation store, and trust config."""
    import subprocess

    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )
    from synapse_channel.core.tls import certificate_sha256_pin

    certfile = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout",
            str(key),
            "-out",
            str(certfile),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    pin = certificate_sha256_pin(certfile)
    peer = FederationPeer(
        domain_id=domain_id,
        namespaces=frozenset({"PROJ"}),
        certificate_pins=frozenset({pin}),
        signing_key_ids=frozenset({"key-b"}),
        scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
        expires_at=expires_at,
    )
    store = tmp_path / "fed.json"
    save_store(
        store,
        [
            FederationRecord(
                peer=peer,
                provenance=PeerProvenance(source="t", imported_at=1.0, confirmed_by="op"),
            )
        ],
    )
    trust = tmp_path / "trust.json"
    trust.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    peer_id: {
                        "domain_id": domain_id,
                        "namespace": "PROJ",
                        "signing_key_ids": ["key-b"],
                        "certfiles": [str(certfile)],
                    }
                },
            }
        )
    )
    return certfile, store, trust


def _doctor_fleet_config(tmp_path: Path, peers: list[tuple[str, str, str | None]]) -> Path:
    """Write peer-specific token files and their versioned Fleet configuration."""
    entries = []
    for peer_id, uri, token in peers:
        entry = {"id": peer_id, "uri": uri, "interval": 5.0, "limit": 500}
        if token is not None:
            token_path = tmp_path / f"{peer_id}.token"
            token_path.write_text(token, encoding="utf-8")
            token_path.chmod(0o600)
            entry["token_file"] = token_path.name
        entries.append(entry)
    config_path = tmp_path / "fleet.json"
    config_path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-a",
                "state_dir": str(tmp_path / "state"),
                "licence_file": "licence.json",
                "licence_trust_store": "trust-store",
                "scheduler": {
                    "max_concurrency": 2,
                    "max_pages": 4,
                    "max_events": 100,
                    "max_peer_seconds": 1.0,
                },
                "peers": entries,
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _token_capturing_transport(monkeypatch: pytest.MonkeyPatch) -> dict[str, str | None]:
    """Record each peer URI and its independently selected credential."""
    seen = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""
        seen[uri] = token

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    return seen
