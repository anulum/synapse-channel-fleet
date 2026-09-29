# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — top-level operator parser tests
"""Parse every command family and reject malformed peer/retention arguments."""

import argparse

import pytest

from synapse_fleet.fleet_cli_parser import build_parser, parse_peer


def test_peer_parser_requires_both_identity_and_uri():
    assert parse_peer("hub-b=ws://127.0.0.1:8876") == (
        "hub-b",
        "ws://127.0.0.1:8876",
    )
    for malformed in ("hub-b", "=ws://peer", "hub-b="):
        with pytest.raises(argparse.ArgumentTypeError, match="expected PEER_ID=WS_URI"):
            parse_peer(malformed)


def test_parser_composes_sync_doctor_federation_and_journal_groups():
    parser = build_parser()

    sync = parser.parse_args(
        [
            "sync",
            "run",
            "--state-dir",
            "state",
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--once",
        ]
    )
    assert sync.command == "sync"
    assert sync.action == "run"
    assert sync.peer == [("hub-b", "ws://peer:8876")]
    assert sync.once is True

    doctor = parser.parse_args(
        [
            "doctor",
            "--state-dir",
            "state",
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://peer:8876",
        ]
    )
    assert doctor.command == "doctor"
    assert doctor.peer == [("hub-b", "wss://peer:8876")]

    federation = parser.parse_args(
        ["federation", "list", "--federation-store", "federation.json", "--json"]
    )
    assert federation.fed_action == "list"
    assert federation.json is True

    journal = parser.parse_args(["journal", "prune", "--state-dir", "state", "--before-checkpoint"])
    assert journal.journal_action == "prune"
    assert journal.before_checkpoint is True


def test_prune_parser_requires_explicit_checkpoint_boundary():
    with pytest.raises(SystemExit) as failure:
        build_parser().parse_args(["journal", "prune", "--state-dir", "state"])
    assert failure.value.code == 2


def test_doctor_parser_accepts_config_and_deprecated_token():
    args = build_parser().parse_args(
        [
            "doctor",
            "--state-dir",
            "state",
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--config",
            "fleet.json",
            "--credentials-dir",
            "creds",
        ]
    )
    assert args.config == "fleet.json"
    assert args.credentials_dir == "creds"
    assert not hasattr(args, "token")


@pytest.mark.parametrize(
    "command",
    [
        ["sync", "run"],
        ["doctor", "--state-dir", "s", "--local-id", "a", "--peer", "hub-b=ws://p:1"],
    ],
)
def test_the_process_visible_inline_token_flag_is_gone(command, capsys):
    with pytest.raises(SystemExit) as exit_info:
        build_parser().parse_args([*command, "--token", "secret"])
    assert exit_info.value.code == 2
    assert "unrecognized arguments: --token secret" in capsys.readouterr().err


def test_doctor_help_names_no_inline_token(capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["doctor", "--help"])
    help_text = capsys.readouterr().out
    normalized = " ".join(help_text.split())
    assert "--token " not in normalized
    assert "federation store file; must be paired with" in normalized
    assert "operator trust config; must be paired with --federation-store" in normalized
    assert "finite, nonnegative absolute peer clock skew" in normalized


def test_health_parser_preserves_whether_configured_age_was_explicit():
    parser = build_parser()

    default_age = parser.parse_args(["health", "--config", "fleet.json"])
    explicit_age = parser.parse_args(
        ["health", "--config", "fleet.json", "--max-status-age", "300"]
    )

    assert default_age.max_status_age is None
    assert explicit_age.max_status_age == 300.0
