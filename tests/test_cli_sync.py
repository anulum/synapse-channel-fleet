# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Public daemon mirroring and trust admission regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.multihub_federation import MultiHubAuthoriser
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent

from cli_legacy_support import (
    TransportState,
    _event,
    _licence_args,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli, peer_transport_selection


def test_sync_run_once_mirrors_and_writes_status(
    tmp_path: Path, fake_transport: TransportState
) -> None:
    """Persist a complete first pull and report the exact transport coordinates."""
    state = tmp_path / "state"
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
        ]
    )
    assert code == 0
    assert fake_transport["target"] == {
        "uri": "ws://peer:8876",
        "local_id": "fleet-a",
        "token": None,
        "limit": 500,
    }
    status = json.loads((state / "status.json").read_text())
    assert status["local_id"] == "fleet-a"
    assert status["peers"][0]["cursor"] == 2


def test_sync_run_resumes_on_second_invocation(
    tmp_path: Path, fake_transport: TransportState
) -> None:
    """Resume the next public invocation beyond its previously durable cursor."""
    state = tmp_path / "state"
    argv = [
        "sync",
        "run",
        "--state-dir",
        str(state),
        "--local-id",
        "fleet-a",
        "--peer",
        "hub-b=ws://peer:8876",
        *_licence_args(tmp_path),
        "--once",
    ]
    assert cli.main(argv) == 0
    fake_transport["events"].append(_event(3))
    fake_transport["calls"].clear()
    assert cli.main(argv) == 0
    assert fake_transport["calls"][0] == 2, "second run must resume past the mirror"
    status = json.loads((state / "status.json").read_text())
    assert status["peers"][0]["cursor"] == 3


def test_sync_run_requires_both_trust_flags_together(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Require federation records and trust configuration as a pair."""
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path / "s"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
            "--trust-config",
            str(tmp_path / "t.json"),
        ]
    )
    assert code == 2
    assert "must be used together" in capsys.readouterr().err


def test_sync_run_with_trust_gate_blocks_an_unpinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A real authoriser (deny — the peer is not in the store) must stop the
    # poll before the transport is even consulted: the cursor stays at 0.
    """Keep the cursor unchanged when the actual federation grant denies a pull."""
    import subprocess

    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    certfile = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(certfile),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
        ],
        check=True,
        capture_output=True,
    )
    # Federation store grants a DIFFERENT domain, so the pull is denied.
    peer = FederationPeer(
        domain_id="hub-x",
        namespaces=frozenset({"PROJ"}),
        scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
    )
    store = tmp_path / "fed.json"
    save_store(
        store,
        [
            FederationRecord(
                peer=peer, provenance=PeerProvenance(source="t", imported_at=1.0, confirmed_by="op")
            )
        ],
    )
    trust = tmp_path / "trust.json"
    trust.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    "hub-b": {
                        "domain_id": "hub-b",
                        "namespace": "PROJ",
                        "signing_key_ids": ["key-b"],
                        "certfiles": [str(certfile)],
                    }
                },
            }
        )
    )

    calls = {"n": 0}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        authoriser: MultiHubAuthoriser | None = None,
        **_kw: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""

        async def fetch(after_seq: int) -> list[StoredEvent]:
            # Mirror the core transport: consult the authoriser first,
            # deny-closed before any network work.
            """Supply the scenario response for the requested journal cursor."""
            if authoriser is not None and not authoriser().allowed:
                raise ConnectionError("multihub pull denied")
            calls["n"] += 1
            return []

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    state = tmp_path / "state"
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust),
        ]
    )
    assert code == 0
    status = json.loads((state / "status.json").read_text())
    assert status["peers"][0]["cursor"] == 0
    assert status["peers"][0]["consecutive_failures"] == 1
    assert calls["n"] == 0, "denied poll must not reach the transport body"


def test_multiple_peers_are_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Construct separate fetchers and persist both configured peer cursors."""
    fetchers = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        """Record connector arguments and return the test event stream."""

        async def fetch(after_seq: int) -> list[StoredEvent]:
            """Supply the scenario response for the requested journal cursor."""
            return [e for e in [_event(1)] if e.seq > after_seq]

        fetchers[uri] = True
        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", fake_network_fetcher)
    state = tmp_path / "state"
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://b:8876",
            "--peer",
            "hub-c=ws://c:8876",
            *_licence_args(tmp_path, hub_limit=3),
            "--once",
        ]
    )
    assert code == 0
    assert set(fetchers) == {"ws://b:8876", "ws://c:8876"}
    status = json.loads((state / "status.json").read_text())
    assert [p["peer_id"] for p in status["peers"]] == ["hub-b", "hub-c"]
