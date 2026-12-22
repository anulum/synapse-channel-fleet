# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual diagnostic refusal category parity
"""Preserve typed authentication refusals across real transport and credential redaction."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest
from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher

from cli_offline_runtime_support import object_map, receipt
from doctor_live_process_support import LOCAL_ID, PEER_ID, live_diagnostic, peer_finding
from hang_guard import HANG_GUARD_SECONDS
from peer_refusal_process_support import refusal_peer
from synapse_fleet.doctor import diagnose
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.journal_atomic import atomic_replace_bytes
from synapse_fleet.live_token_fetcher import LiveTokenFetcher
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.pinned_transport import pinned_tls_prober_from_pem
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import StaticTokenSource, TokenFileSource


async def test_real_token_refusal_survives_redaction_then_recovers(tmp_path: Path) -> None:
    """Distinguish rejected credentials through public diagnose, maintenance API and CLI."""
    valid = "owned-valid-probe-token"
    invalid = "owned-invalid-probe-token"
    async with live_diagnostic(
        tmp_path / "token-refusal", authenticator=TokenAuthenticator([valid])
    ) as runtime:
        token = runtime.root / "peer.token"
        atomic_replace_bytes(token, valid.encode(), label="owned diagnostic token")
        body = object_map(json.loads(runtime.config.read_text()))
        peers = body["peers"]
        assert isinstance(peers, list) and len(peers) == 1
        object_map(peers[0])["token_file"] = str(token)
        atomic_replace_bytes(
            runtime.config, json.dumps(body).encode(), label="owned authenticated config"
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        material = runtime.material
        trust = FederationTrust.load(
            federation_store=material.fleet_federation_store,
            trust_config=material.fleet_trust_config,
            client_certificate_file=material.client_certificate,
            client_key_file=material.client_key,
        )
        source = TokenFileSource(token, peer_id=PEER_ID)

        def fetcher(link: PeerLink) -> EventFetcher:
            """Use the actual token reload, trust snapshot and Core mTLS transport."""
            return LiveTrustFetcher(link=link, local_id=LOCAL_ID, token_source=source, trust=trust)

        prober = pinned_tls_prober_from_pem(
            material.server_certificate.read_text(),
            source="owned authentication diagnostic pin",
            client_certificate_pem=material.client_certificate.read_bytes(),
            client_key_pem=material.client_key.read_bytes(),
        )
        atomic_replace_bytes(token, invalid.encode(), label="owned rejected token")
        report = await diagnose(
            local_id=LOCAL_ID,
            links=[PeerLink(peer_id=PEER_ID, uri=runtime.uri)],
            state_dir=runtime.state,
            fetcher_factory=fetcher,
            tls_prober=prober,
        )
        assert report.peers[0].failure_kind == "authentication"
        assert report.peers[0].error == "Peer authentication failed."
        preview = build_maintenance_preview(
            runtime.config,
            runtime.config,
            runtime.root / "unused-owned-rollback",
            report=report,
            replacement_report=report,
            service_pid=os.getpid(),
        )
        assert any(item.reason == "authentication_failed" for item in preview.findings)
        _, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 1))
        assert peer["failure_kind"] == "authentication"
        assert peer["error"] == "Peer authentication failed."
        command = await runtime.invoke(
            [
                "maintenance",
                "preview",
                "--config",
                str(runtime.config),
                "--replacement-config",
                str(runtime.config),
                "--rollback-state-dir",
                str(runtime.root / "unused-owned-rollback"),
                "--service-pid",
                str(os.getpid()),
                "--json",
            ],
            1,
        )
        output = command["stdout"]
        assert isinstance(output, str)
        findings = object_map(json.loads(output))["findings"]
        assert isinstance(findings, list)
        assert any(object_map(item)["reason"] == "authentication_failed" for item in findings)
        for call in runtime.calls:
            assert valid not in str(call) and invalid not in str(call)
        atomic_replace_bytes(token, valid.encode(), label="owned credential recovery")
        recovered = await diagnose(
            local_id=LOCAL_ID,
            links=[PeerLink(peer_id=PEER_ID, uri=runtime.uri)],
            state_dir=runtime.state,
            fetcher_factory=fetcher,
            tls_prober=prober,
        )
        assert recovered.peers[0].reachable and recovered.peers[0].failure_kind is None
        assert recovered.peers[0].error is None
        _, recovered_peer = peer_finding(
            await runtime.invoke([*runtime.doctor_args(), "--json"], 0)
        )
        assert recovered_peer["failure_kind"] is None and recovered_peer["error"] is None
        receipt(
            runtime.root / "refusal-observations.json",
            {
                "rejected": report.to_dict(),
                "recovered": recovered.to_dict(),
                "registered_CLI_calls": len(runtime.calls),
                "hubs_started": 1,
                "standing_services_changed": False,
                "owned_URI": runtime.uri,
            },
        )


@pytest.mark.parametrize("status", [401, 403, 500])
async def test_actual_http_refusal_uses_status_not_peer_body(tmp_path: Path, status: int) -> None:
    """Classify actual upgrade refusal statuses without interpreting an unrelated body."""
    async with refusal_peer(http_status=status) as uri:

        def fetcher(link: PeerLink) -> EventFetcher:
            """Use the real Core transport through the ordinary token-redaction wrapper."""
            return LiveTokenFetcher(
                link=link,
                local_id="owned-http-probe",
                token_source=StaticTokenSource("owned-http-token"),
                fetcher_builder=network_fetcher,
            )

        report = await diagnose(
            local_id="owned-http-probe",
            links=[PeerLink(peer_id="refusal-peer", uri=uri)],
            state_dir=tmp_path / "state",
            fetcher_factory=fetcher,
        )
        peer = report.peers[0]
        assert not peer.reachable
        assert peer.failure_kind == ("authentication" if status in (401, 403) else "transport")
        assert peer.error == (
            "Peer authentication failed." if status in (401, 403) else "Peer probe failed."
        )
        assert "unrelated peer failure" not in json.dumps(report.to_dict())
        receipt(tmp_path / "http-refusal-observations.json", report.to_dict())


@pytest.mark.parametrize(
    "code,reason",
    [(4010, "superseded"), (4010, "authentication 403"), (1000, "auth denied"), (None, "")],
)
async def test_actual_closed_transport_does_not_invent_authentication(
    tmp_path: Path, code: int | None, reason: str
) -> None:
    """Treat supersession, unrelated close text and missing close frames as transport failures."""
    async with refusal_peer(close_code=code, reason=reason) as uri:

        def fetcher(link: PeerLink) -> EventFetcher:
            """Use the actual unwrapped Core exception cause for an open controlled peer."""
            return network_fetcher(
                link.uri, local_id="owned-close-probe", timeout=HANG_GUARD_SECONDS
            )

        report = await diagnose(
            local_id="owned-close-probe",
            links=[PeerLink(peer_id="refusal-peer", uri=uri)],
            state_dir=tmp_path / "state",
            fetcher_factory=fetcher,
        )
        assert report.peers[0].failure_kind == "transport"
        assert report.peers[0].error == "Peer probe failed."
        receipt(tmp_path / "close-refusal-observations.json", report.to_dict())


async def test_public_diagnosis_reports_real_token_constructor_failure(tmp_path: Path) -> None:
    """Keep an unavailable credential in the safe per-peer report before any connection."""
    source = TokenFileSource(tmp_path / "absent.token", peer_id="absent-token")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        uri = f"ws://127.0.0.1:{reservation.getsockname()[1]}"

        def fetcher(link: PeerLink) -> EventFetcher:
            """Read the real missing token at the actual transport constructor boundary."""
            return LiveTokenFetcher(
                link=link,
                local_id="owned-missing-token",
                token_source=source,
                fetcher_builder=network_fetcher,
            )

        report = await diagnose(
            local_id="owned-missing-token",
            links=[PeerLink(peer_id="absent-token", uri=uri)],
            state_dir=tmp_path / "state",
            fetcher_factory=fetcher,
        )
        assert report.peers[0].failure_kind == "transport"
        assert report.peers[0].error == "Peer probe failed."
        assert not report.peers[0].reachable and not source.path.exists()
        receipt(tmp_path / "constructor-refusal-observations.json", report.to_dict())
