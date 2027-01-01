# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — sync scheduler CLI tests
"""Exercise bounded scheduler flags and additive status through the real CLI."""

import json
from pathlib import Path

import pytest
from synapse_channel.core.persistence import StoredEvent

from licence_test_support import write_licence_material
from synapse_fleet import cli, peer_transport_selection
from synapse_fleet.fleet_config import load_fleet_config

ROOT = Path(__file__).parents[1]


@pytest.fixture()
def two_event_transport(monkeypatch):
    events = [
        StoredEvent(seq=index, ts=1000.0 + index, kind="task_update", payload={"n": index})
        for index in (1, 2)
    ]

    def factory(_uri, *, limit=None, **_kwargs):
        async def fetch(after_seq):
            return [event for event in events if event.seq > after_seq][: limit or 500]

        return fetch

    monkeypatch.setattr(peer_transport_selection, "network_fetcher", factory)
    return events


def test_budget_flags_report_resumable_partial_progress(tmp_path, two_event_transport, capsys):
    state = tmp_path / "state"
    licence = write_licence_material(tmp_path, hub_limit=2)
    argv = [
        "sync",
        "run",
        "--state-dir",
        str(state),
        "--local-id",
        "fleet-a",
        "--peer",
        "hub-b=ws://peer:8876",
        "--licence-file",
        str(licence.licence_path),
        "--licence-trust-store",
        str(licence.trust_path),
        "--max-concurrency",
        "2",
        "--max-pages",
        "4",
        "--max-events",
        "1",
        "--max-peer-seconds",
        "1.0",
        "--once",
    ]

    assert cli.main(argv) == 0
    status = json.loads((state / "status.json").read_text())
    peer = status["peers"][0]
    assert peer["cursor"] == 1
    assert peer["caught_up"] is False
    assert peer["budget_exhausted_reason"] == "events"
    assert peer["last_cycle_pages"] == peer["last_cycle_events"] == 1

    assert cli.main(["sync", "status", "--state-dir", str(state)]) == 0
    rendered = capsys.readouterr().out
    assert "caught_up=false budget=events pages=1 events=1" in rendered

    assert cli.main(argv) == 0
    resumed = json.loads((state / "status.json").read_text())["peers"][0]
    assert resumed["cursor"] == 2
    assert resumed["caught_up"] is True
    assert resumed["budget_exhausted_reason"] is None
    capsys.readouterr()
    assert cli.main(["sync", "status", "--state-dir", str(state)]) == 0
    caught_up = capsys.readouterr().out
    assert "caught_up=true pages=1 events=1" in caught_up
    assert "budget=" not in caught_up


@pytest.mark.parametrize(
    ("flag", "value", "match"),
    [
        ("--max-concurrency", "0", "max_concurrency"),
        ("--max-pages", "0", "max_pages"),
        ("--max-events", "0", "max_events"),
        ("--max-peer-seconds", "nan", "--max-peer-seconds must be a finite number"),
        ("--interval", "nan", "--interval must be a finite number"),
    ],
)
def test_invalid_scheduler_limits_exit_two(tmp_path, capsys, flag, value, match):
    licence = write_licence_material(tmp_path, hub_limit=2)
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--licence-file",
            str(licence.licence_path),
            "--licence-trust-store",
            str(licence.trust_path),
            flag,
            value,
            "--once",
        ]
    )

    assert code == 2
    assert match in capsys.readouterr().err


def test_legacy_status_without_progress_fields_still_renders(tmp_path, capsys):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    path = state / "status.json"
    path.write_text(
        json.dumps(
            {
                "local_id": "fleet-a",
                "written_at": 1.0,
                "peers": [
                    {
                        "peer_id": "hub-b",
                        "cursor": 3,
                        "consecutive_failures": 0,
                        "last_error": None,
                        "clock_skew_seconds": None,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)

    assert cli.main(["sync", "status", "--state-dir", str(state)]) == 0
    rendered = capsys.readouterr().out
    assert "hub-b: cursor=3" in rendered
    assert "caught_up" not in rendered


def test_systemd_unit_uses_config_and_protected_credentials_without_secret_argv(tmp_path):
    unit = (ROOT / "deploy" / "synapse-fleet-sync@.service").read_text(encoding="utf-8")
    runbook = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")
    example = json.loads((ROOT / "deploy" / "fleet.example.json").read_text(encoding="utf-8"))

    assert "LoadCredential=peer:/etc/synapse-fleet/credentials/%i" in unit
    assert "signed licence" in unit
    assert "StateDirectoryMode=0700" in unit
    assert "UMask=0077" in unit
    assert "--config /etc/synapse-fleet/%i.json" in unit
    assert "FLEET_TOKEN" not in unit
    assert "EnvironmentFile=" not in unit
    assert "$FLEET" not in unit
    assert "never enter `ExecStart`" in runbook
    assert "service umask `0077`" in runbook
    assert example["scheduler"] == {
        "max_concurrency": 4,
        "max_pages": 16,
        "max_events": 5000,
        "max_peer_seconds": 10.0,
    }
    assert example["version"] == 3 and "spend" not in example  # spend stays disabled
    assert example["licence_file"] == "credential:peer_fleet.licence.json"
    assert example["licence_trust_store"] == "/etc/synapse-fleet/licence-trust.json"
    parsed = load_fleet_config(
        ROOT / "deploy/fleet.example.json",
        credentials_directory=tmp_path / "runtime-credentials",
    )
    assert [peer.peer_id for peer in parsed.peers] == ["hubB", "hubC"]
    assert parsed.version == 3 and parsed.spend is None
    assert parsed.licence_file == tmp_path / "runtime-credentials/peer_fleet.licence.json"
    assert str(parsed.licence_trust_store) == "/etc/synapse-fleet/licence-trust.json"
    assert parsed.peers[0].token_file == tmp_path / "runtime-credentials/peer_hubB.token"


def test_user_systemd_replacement_keeps_identity_and_credentials_out_of_argv():
    unit = (ROOT / "deploy" / "synapse-fleet-user-sync@.service").read_text(encoding="utf-8")
    runbook = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")

    assert "LoadCredential=peer:%h/.config/synapse-fleet/credentials/%i" in unit
    assert "StateDirectory=synapse-fleet/%i" in unit
    assert "StateDirectoryMode=0700" in unit
    assert "UMask=0077" in unit
    assert "config validate" in unit
    assert "%h/.config/synapse-fleet/%i.json --credentials-dir %d" in unit
    assert "--config %h/.config/synapse-fleet/%i.json" in unit
    assert "ConditionFileIsExecutable=/opt/synapse-fleet/.venv/bin/synapse-fleet" in unit
    assert "WantedBy=default.target" in unit
    assert "User=" not in unit
    assert "Group=" not in unit
    assert "FLEET_TOKEN" not in unit
    assert "EnvironmentFile=" not in unit
    assert "$FLEET" not in unit
    assert "slash-qualified identity in `%i`" in runbook
    assert "Replacement is mandatory: deleting the" in runbook
    assert "historical file without installing the audited unit" in runbook
    assert "must report `disabled`" in runbook
    assert ".venv/share/synapse-fleet/synapse-fleet-user-sync@.service" in runbook


def test_deployment_assets_have_a_deterministic_wheel_install_path():
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    runbook = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")

    assert "[tool.setuptools.data-files]" in metadata
    assert '"share/synapse-fleet"' in metadata
    assert '"deploy/fleet.example.json"' in metadata
    assert '"deploy/fleet.example.json.license"' in metadata
    assert '"deploy/*.service"' in metadata
    assert ".venv/share/synapse-fleet/fleet.example.json" in runbook
    assert ".venv/share/synapse-fleet/synapse-fleet-sync@.service" in runbook
    assert ".venv/.../deploy/" not in runbook


def test_cross_hub_assets_have_a_complete_deterministic_wheel_install_path():
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    expected = {
        "audit_equality.sh",
        "command_deadline.sh",
        "dependency_evidence_io.py",
        "dependency_unblock.sh",
        "dependency_unblock_validate.py",
        "otel_federated_trace.sh",
        "otel_federated_trace_common.sh",
        "otel_federated_trace_validate.py",
        "partition_drill.sh",
        "partition_drill_common.sh",
        "partition_drill_contract.py",
        "partition_drill_io.py",
        "partition_drill_offline.py",
        "partition_drill_phases.py",
        "partition_drill_validate.py",
    }
    source_assets = {
        path.name
        for path in (ROOT / "demos" / "cross-hub").iterdir()
        if path.is_file() and path.suffix in {".py", ".sh"}
    }

    assert source_assets == expected
    assert '"share/synapse-fleet/demos/cross-hub"' in metadata
    assert '"demos/cross-hub/*.sh"' in metadata
    assert '"demos/cross-hub/*.py"' in metadata
