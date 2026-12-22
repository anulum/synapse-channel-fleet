# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — daemon status freshness through authenticated hub probes
"""Exercise the operator command against two real packaged TLS hubs."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import pytest
from synapse_channel.core.multihub_follower import EventFetcher

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import FLEET_BIN, LiveHub, running_hub, write_live_fleet_config
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet import doctor
from synapse_fleet.doctor import diagnose
from synapse_fleet.journal_snapshot import read_mirror_reports
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import SyncStatus, write_status


@dataclass(frozen=True)
class Deployment:
    """Two authenticated peers and the exact daemon state under diagnosis."""

    state: Path
    config: Path
    hubs: tuple[LiveHub, LiveHub]

    def doctor(self, *extra: str) -> subprocess.CompletedProcess[str]:
        """Invoke the installed operator command with real pinned mTLS probes."""
        arguments = [
            str(FLEET_BIN),
            "doctor",
            "--config",
            str(self.config),
            "--state-dir",
            str(self.state),
            "--local-id",
            "fleet-otel-e2e",
        ]
        for hub in self.hubs:
            arguments.extend(["--peer", f"{hub.hub_id}={hub.uri}"])
        return subprocess.run(
            arguments + list(extra), capture_output=True, text=True, timeout=HANG_GUARD_SECONDS
        )

    def sync(self) -> None:
        """Run the real daemon through one completed authenticated sync cycle."""
        result = subprocess.run(
            [str(FLEET_BIN), "sync", "run", "--config", str(self.config), "--once"],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == 0, result.stderr

    def alter_snapshot(self, **changes: str | float) -> None:
        """Inject a persisted status fault while retaining actual peer observations."""
        path = self.state / "status.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document.update(changes)
        path.write_text(json.dumps(document), encoding="utf-8")


@pytest.fixture()
def deployment(tmp_path: Path) -> Iterator[Deployment]:
    """Serve two real hubs with certificates outside the expiry warning window."""
    with (
        running_hub(tmp_path, "doctor-a", validity_days=365) as a,
        running_hub(tmp_path, "doctor-b", validity_days=365) as b,
    ):
        state = tmp_path / "state"
        config = write_live_fleet_config(tmp_path, state_dir=state, hubs=[a, b])
        yield Deployment(state, config, (a, b))


def test_missing_status_cannot_be_hidden_by_healthy_tls_peers(deployment: Deployment) -> None:
    """Live reachability remains successful while missing daemon evidence fails health."""
    result = deployment.doctor("--json")
    document = json.loads(result.stdout)
    assert result.returncode == 1, result.stderr
    assert document["healthy"] is False
    assert document["status_age_s"] is None
    assert document["status_warnings"] == ["daemon status missing"]
    assert len(document["peers"]) == 2
    assert all(peer["reachable"] and peer["warnings"] == [] for peer in document["peers"])
    text = deployment.doctor()
    assert text.returncode == 1
    assert "! daemon status missing" in text.stdout
    assert "UNREACHABLE" not in text.stdout


def test_real_sync_status_and_age_limit_control_health(deployment: Deployment) -> None:
    """A completed cycle is fresh; stale evidence fails until the operator's limit allows it."""
    deployment.sync()
    fresh = deployment.doctor("--json")
    document = json.loads(fresh.stdout)
    assert fresh.returncode == 0, fresh.stderr
    assert document["healthy"] is True
    assert document["status_warnings"] == []
    assert 0 <= document["status_age_s"] < 300
    deployment.alter_snapshot(written_at=time.time() - 600)
    stale = deployment.doctor("--json")
    document = json.loads(stale.stdout)
    assert stale.returncode == 1
    assert document["status_age_s"] >= 600
    assert document["status_warnings"][0].startswith("daemon status stale:")
    assert all(peer["reachable"] and not peer["warnings"] for peer in document["peers"])
    assert deployment.doctor("--max-status-age", "900").returncode == 0
    assert deployment.doctor("--max-status-age", "0").returncode == 1


def test_future_and_wrong_identity_status_are_distinct_findings(deployment: Deployment) -> None:
    """Future timestamps stay negative instead of being clamped to a fresh observation."""
    deployment.sync()
    deployment.alter_snapshot(written_at=time.time() + 3600, local_id="another-fleet")
    result = deployment.doctor("--json", "--max-status-age", "9000")
    document = json.loads(result.stdout)
    assert result.returncode == 1
    assert document["status_age_s"] < 0
    assert document["status_warnings"] == [
        "daemon status timestamp is in the future",
        "daemon status local_id disagrees with diagnosis",
    ]
    assert all(peer["reachable"] for peer in document["peers"])
    text = deployment.doctor()
    assert text.returncode == 1
    assert "s in the future" in text.stdout
    assert "daemon status local_id disagrees" in text.stdout


@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "-1"])
def test_cli_refuses_invalid_status_age_before_state(
    tmp_path: Path,
    value: str,
) -> None:
    """Invalid thresholds fail configuration before creating state or opening transport."""
    state = tmp_path / "state"
    result = subprocess.run(
        [
            str(FLEET_BIN),
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-a=ws://127.0.0.1:1",
            f"--max-status-age={value}",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 2
    assert "maximum status age must be finite and nonnegative" in result.stderr
    assert not state.exists()


@pytest.mark.parametrize("value", [True, "invalid", float("nan"), float("inf"), -1.0])
async def test_api_refuses_invalid_status_age_before_state(tmp_path: Path, value: object) -> None:
    """Runtime callers receive the same validation as the operator command."""
    state = tmp_path / "state"
    with raises_for_invalid_argument(
        ValueError,
        match="maximum status age must be finite and nonnegative",
        untyped=not isinstance(value, (int, float)),
    ):
        await diagnose(
            local_id="fleet-a",
            links=[],
            state_dir=state,
            fetcher_factory=_unexpected_fetch,
            max_status_age_seconds=cast(float, value),
        )
    assert not state.exists()


@pytest.mark.parametrize("value", [True, "invalid", float("nan"), float("inf")])
async def test_api_refuses_invalid_clock_before_state(tmp_path: Path, value: object) -> None:
    """An unusable wall clock cannot produce a current status assessment."""
    state = tmp_path / "state"
    with pytest.raises(ValueError, match="doctor clock must be finite"):
        await diagnose(
            local_id="fleet-a",
            links=[],
            state_dir=state,
            fetcher_factory=_unexpected_fetch,
            clock=lambda: cast(float, value),
        )
    assert not state.exists()


def _unexpected_fetch(link: PeerLink) -> EventFetcher:
    """Fail if validation-only passes try to contact a peer."""
    pytest.fail(f"unexpected transport for {link.peer_id}")


async def test_empty_peer_set_does_not_report_healthy(tmp_path: Path) -> None:
    """A real, fresh snapshot cannot turn a pass with no peer probes green."""
    write_status(tmp_path, SyncStatus("fleet-a", 100.0))
    report = await diagnose(
        local_id="fleet-a",
        links=[],
        state_dir=tmp_path,
        fetcher_factory=_unexpected_fetch,
        clock=lambda: 100.0,
        max_status_age_seconds=0,
    )
    assert report.status_age_s == 0
    assert report.status_warnings == ("no peers configured for diagnosis",)
    assert report.healthy is False


async def test_a_snapshot_written_during_the_mirror_read_is_not_in_the_future(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The daemon may write while doctor reads; the status age uses a clock read after it.

    The clock moves on at every call, and a fake daemon writes its snapshot at the
    current fake time during the mirror read. Measured on the clock read before
    the read, that snapshot was in the future and raised a false warning.
    """
    clock = [100.0]

    def ticking_clock() -> float:
        clock[0] += 1.0
        return clock[0]

    def daemon_writes_during_the_read(state_dir: Path, peers: tuple[str, ...]) -> object:
        write_status(tmp_path, SyncStatus("fleet-a", clock[0] + 0.5))
        return read_mirror_reports(state_dir, peers)

    monkeypatch.setattr(doctor, "read_mirror_reports", daemon_writes_during_the_read)
    report = await diagnose(
        local_id="fleet-a",
        links=[],
        state_dir=tmp_path,
        fetcher_factory=_unexpected_fetch,
        clock=ticking_clock,
        max_status_age_seconds=60,
    )
    assert report.status_age_s == 0.5
    assert "daemon status timestamp is in the future" not in report.status_warnings
