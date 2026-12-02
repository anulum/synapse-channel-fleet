# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the spend CLI's revocation options moved into the versioned config
"""The removed ``--revocations``, ``--dir`` and ``--keys`` options fail loudly, never silently."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.core.spend_epoch import sign_owner_revocation

from spend_owner_support import OPERATOR_KEY, OPERATOR_KEYS, enable_spend, write_json
from synapse_fleet import cli

BODY: dict[str, object] = {
    "pool_id": "pool-a",
    "revoked_epoch": 1,
    "new_epoch": 2,
    "new_owner_hub_id": "owner-hub-2",
    "ledger_sequence": 1,
    "ledger_digest": "b" * 64,
    "attestation": "old_key_revoked",
    "cause": "rotating the owner",
    "issued_at": "2026-10-01T00:00:00Z",
}


def _config(tmp_path: Path) -> Path:
    """A version-2 Fleet config; it loads, and its spend is disabled."""
    return write_json(
        tmp_path / "fleet.json",
        {
            "version": 2,
            "local_id": "fleet-a",
            "state_dir": "state",
            "licence_file": "fleet.licence.json",
            "licence_trust_store": "licence-trust.json",
            "scheduler": {
                "max_concurrency": 1,
                "max_pages": 1,
                "max_events": 10,
                "max_peer_seconds": 1,
            },
            "peers": [{"id": "owner-hub", "uri": "ws://127.0.0.1:9", "interval": 1, "limit": 10}],
        },
    )


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = cli.main(["spend", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (
            ["reserve", "--config", "F", "--peer", "p", "--file", "D", "--revocations", "R"],
            "unrecognized arguments: --revocations R",
        ),
        (
            ["settle", "--config", "F", "--peer", "p", "--file", "D", "--revocations", "R"],
            "unrecognized arguments: --revocations R",
        ),
        (
            ["status", "--config", "F", "--peer", "p", "--pool", "x", "--revocations", "R"],
            "unrecognized arguments: --revocations R",
        ),
        (
            ["revocation", "add", "--dir", "R", "--keys", "K", "--file", "S"],
            "the following arguments are required: --config",
        ),
        (
            ["revocation", "add", "--config", "F", "--dir", "R", "--keys", "K", "--file", "S"],
            "unrecognized arguments: --dir R --keys K",
        ),
        (["revocation", "list", "--dir", "R"], "the following arguments are required: --config"),
        (["revocation", "list", "--config", "F", "--dir", "R"], "unrecognized arguments: --dir R"),
    ],
    ids=[
        "reserve-revocations",
        "settle-revocations",
        "status-revocations",
        "add-dir-keys",
        "add-config-dir-keys",
        "list-dir",
        "list-config-dir",
    ],
)
def test_a_removed_option_is_refused_by_the_parser(
    capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    """Each removed option stops the command with a usage error naming it; nothing runs."""
    with pytest.raises(SystemExit) as stopped:
        cli.main(["spend", *argv])
    assert stopped.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == "" and message in captured.err


def test_revocation_commands_need_the_spend_section(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With spend disabled, ``revocation add`` and ``list`` exit 2 and write nothing."""
    config = _config(tmp_path)
    signed = write_json(
        tmp_path / "signed.json", sign_owner_revocation(BODY, OPERATOR_KEY, "operator-1")
    )
    for argv in (
        ["revocation", "add", "--config", str(config), "--file", str(signed)],
        ["revocation", "list", "--config", str(config)],
    ):
        code, out, err = _run(capsys, *argv)
        assert (code, out) == (2, "") and "spend is not configured" in err
    code, _out, err = _run(capsys, "revocation", "list", "--config", str(tmp_path / "none.json"))
    assert code == 2 and err.startswith("error: ")


def test_revocations_are_kept_in_the_configured_store_under_the_pinned_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``add`` verifies under a pinned key into the config's store; ``list`` re-verifies."""
    store = tmp_path / "revocations"
    config = enable_spend(_config(tmp_path), store)
    assert _run(capsys, "revocation", "list", "--config", str(config)) == (0, "", "")
    forger = Ed25519PrivateKey.generate()
    forged = write_json(tmp_path / "forged.json", sign_owner_revocation(BODY, forger, "forger-1"))
    code, out, err = _run(
        capsys, "revocation", "add", "--config", str(config), "--file", str(forged)
    )
    assert (code, out) == (2, "") and "does not trust" in err
    assert list(store.glob("*.json")) == []
    signed = write_json(
        tmp_path / "signed.json", sign_owner_revocation(BODY, OPERATOR_KEY, "operator-1")
    )
    code, out, _err = _run(
        capsys, "revocation", "add", "--config", str(config), "--file", str(signed)
    )
    assert code == 0 and json.loads(out) == BODY
    [record] = [json.loads(path.read_text()) for path in store.glob("*.json")]
    assert record["keys"] == OPERATOR_KEYS
    code, out, _err = _run(capsys, "revocation", "list", "--config", str(config))
    assert code == 0 and json.loads(out) == BODY
    rotated = {"operator-9": base64.b64encode(forger.public_key().public_bytes_raw()).decode()}
    enable_spend(config, store, rotated)  # the operator key is no longer pinned
    code, out, err = _run(capsys, "revocation", "list", "--config", str(config))
    assert (code, out) == (2, "") and "is not a pinned key" in err
