# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual maintenance diagnostic evidence fixtures
"""Bind public maintenance previews to live pinned reads and owned rollback copies."""

from __future__ import annotations

import json
import os
import socket
import stat
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.multihub_transport import network_fetcher
from websockets.asyncio.client import ClientConnection

from cli_offline_runtime_support import object_map, receipt
from doctor_live_process_support import LOCAL_ID, PEER_ID, LiveDiagnostic
from licence_test_support import write_licence_material
from synapse_fleet.doctor import DoctorReport, diagnose
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    seal_read_only,
)
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.maintenance_report import MaintenanceReport
from synapse_fleet.pinned_transport import pinned_connector_from_pem, pinned_tls_prober_from_pem
from synapse_fleet.sync_daemon import PeerLink


def prepare_maintenance(runtime: LiveDiagnostic) -> None:
    """Give the owned fixture a real signed licence outside the warning horizon."""
    root = runtime.root / "maintenance-licence"
    ensure_owner_directory(root, label="owned long-lived maintenance licence")
    licence = write_licence_material(root, hub_limit=2, expires_at=int(time.time()) + 90 * 86400)
    config = object_map(json.loads(runtime.config.read_text()))
    config["licence_file"] = str(licence.licence_path)
    config["licence_trust_store"] = str(licence.trust_path)
    atomic_replace_bytes(
        runtime.config, json.dumps(config).encode(), label="owned maintenance config"
    )


def rollback_copy(runtime: LiveDiagnostic, name: str) -> Path:
    """Create every copied directory and leaf with explicit owner custody at birth.

    Ordinary Windows copying can assign the elevated token's default owner to
    nested objects. Use the real journal creators so the complete rollback tree
    retains the effective SID, protected DACL and native directory namespace.
    """
    root = runtime.root / name
    assert not root.exists()
    ensure_owner_directory(root, label="owned maintenance rollback snapshot")
    for source in sorted(runtime.state.rglob("*")):
        assert not source.is_symlink()
        target = root / source.relative_to(runtime.state)
        if source.is_dir():
            ensure_owner_directory(target, label="owned rollback directory birth")
        else:
            assert source.is_file()
            atomic_replace_bytes(target, source.read_bytes(), label="owned rollback file birth")
            if not source.stat().st_mode & stat.S_IWUSR:
                seal_read_only(target, label="owned sealed rollback file")
            assert target.read_bytes() == source.read_bytes()
    return root


def preview_args(config: Path, rollback: Path) -> list[str]:
    """Use the actual test process as the observed, never signaled local service."""
    return [
        "maintenance",
        "preview",
        "--config",
        str(config),
        "--replacement-config",
        str(config),
        "--rollback-state-dir",
        str(rollback),
        "--service-pid",
        str(os.getpid()),
        "--json",
    ]


async def observed_report(
    runtime: LiveDiagnostic,
    *,
    observed_at: float | None = None,
    peer_clock_offset: float = 0.0,
    no_links: bool = False,
) -> DoctorReport:
    """Measure real peer TLS, welcome clock, pending events and journal integrity.

    Parameters
    ----------
    runtime : LiveDiagnostic
        Owned TLS hub and retained Fleet state.
    observed_at : float | None
        Supported public diagnostic clock sample, without changing the machine clock.
    peer_clock_offset : float
        Supported transport clock offset used to measure a real welcome handshake.
    no_links : bool
        Request an actual incomplete diagnosis without configuring any probe links.
    """
    material = runtime.material
    trust = FederationTrust.load(
        federation_store=material.fleet_federation_store,
        trust_config=material.fleet_trust_config,
        client_certificate_file=material.client_certificate,
        client_key_file=material.client_key,
    )
    snapshot = trust.snapshot_for(PEER_ID)
    connector = pinned_connector_from_pem(
        snapshot.certificate_pem,
        source="owned live maintenance pin",
        client_certificate_pem=snapshot.client_certificate_pem,
        client_key_pem=snapshot.client_key_pem,
    )

    @asynccontextmanager
    async def owned_connector(uri: str) -> AsyncIterator[ClientConnection]:
        """Narrow the actual public Fleet transport while retaining its owned cleanup."""
        async with connector(uri) as connection:
            assert isinstance(connection, ClientConnection)
            yield connection

    def fetcher(link: PeerLink) -> EventFetcher:
        """Use a real authorized pinned transport, including its observed welcome clock."""
        return network_fetcher(
            link.uri,
            local_id=LOCAL_ID,
            connector=owned_connector,
            authoriser=snapshot.authoriser(time.time),
            clock=lambda: time.time() + peer_clock_offset,
        )

    def clock() -> float:
        """Sample the documented caller clock without modifying host or hub state."""
        return time.time() if observed_at is None else observed_at

    prober = pinned_tls_prober_from_pem(
        material.server_certificate.read_text(),
        source="owned live maintenance pin",
        client_certificate_pem=material.client_certificate.read_bytes(),
        client_key_pem=material.client_key.read_bytes(),
    )
    return await diagnose(
        local_id=LOCAL_ID,
        links=[] if no_links else [PeerLink(peer_id=PEER_ID, uri=runtime.uri, batch_limit=100)],
        state_dir=runtime.state,
        fetcher_factory=fetcher,
        clock=clock,
        federation_store=material.fleet_federation_store,
        tls_prober=prober,
    )


def observed_preview(
    runtime: LiveDiagnostic,
    rollback: Path,
    report: DoctorReport,
    *,
    observed_at: float | None = None,
    config: Path | None = None,
) -> MaintenanceReport:
    """Review actual diagnostic evidence through the public nonmutating API."""

    def clock() -> float:
        """Preserve the caller's explicit observation epoch or sample current time."""
        return time.time() if observed_at is None else observed_at

    path = runtime.config if config is None else config
    return build_maintenance_preview(
        path,
        path,
        rollback,
        report=report,
        replacement_report=report,
        service_pid=os.getpid(),
        clock=clock,
    )


def reasons(report: MaintenanceReport) -> set[str]:
    """Extract bounded public findings without inventing a healthy classification."""
    return {item.reason for item in report.findings}


def record_hub_closed(runtime: LiveDiagnostic) -> None:
    """Prove the exact owned loopback endpoint closed after the fixture task joined."""
    port = urlparse(runtime.uri).port
    assert port is not None
    with socket.socket() as probe:
        probe.settimeout(2)
        assert probe.connect_ex(("127.0.0.1", port)) != 0
    receipt(
        runtime.root / "hub-closure.json",
        {
            "owned_port": port,
            "owned_hub_closed": True,
            "registered_CLI_calls": len(runtime.calls),
            "standing_services_changed": False,
            "physical_federation_acceptance": False,
        },
    )
