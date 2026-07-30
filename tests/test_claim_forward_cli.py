# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — claim-forward CLI tests
"""Exercise config-bound claims, retries, failures, and durable status."""

import json
import os
import time

import pytest
from synapse_channel.core.multihub_claim_transport import ClaimForwardError
from synapse_channel.core.multihub_claim_wire import ClaimForwardResult

from licence_test_support import write_licence_material
from synapse_fleet import claim_forward_cli, cli
from trust_test_support import make_certificate, make_federation_store, write_trust_file


def _setup(tmp_path, *, with_token=True):
    licence = write_licence_material(tmp_path, hub_limit=2)
    token_path = tmp_path / "owner.token"
    if with_token:
        token_path.write_text("OWNER-SECRET", encoding="utf-8")
        token_path.chmod(0o600)
    document = {
        "version": 2,
        "local_id": "edge",
        "state_dir": str(tmp_path / "state"),
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 1,
            "max_peer_seconds": 1.0,
        },
        "peers": [
            {
                "id": "owner",
                "uri": "ws://owner:8876",
                "interval": 1.0,
                "limit": 10,
                **({"token_file": str(token_path)} if with_token else {}),
            }
        ],
    }
    config_path = tmp_path / "fleet.json"
    config_path.write_text(json.dumps(document), encoding="utf-8")
    claim_path = tmp_path / "claim.json"
    claim_path.write_text(json.dumps({"note": "operator", "ttl": 60}), encoding="utf-8")
    return config_path, claim_path, token_path


def _argv(config_path, claim_path, *extra):
    return [
        "forward",
        "claim",
        "--config",
        str(config_path),
        "--peer",
        "owner",
        "--namespace",
        "PROJ",
        "--claimant",
        "alice",
        "--task-id",
        "t1",
        "--claim-file",
        str(claim_path),
        *extra,
    ]


def _granted(detail="granted"):
    return ClaimForwardResult(
        granted=True,
        task_id="t1",
        namespace="PROJ",
        owner_hub_id="owner",
        detail=detail,
        grant={
            "task_id": "t1",
            "owner": "alice",
            "lease_expires_at": time.time() + 60.0,
        },
    )


def test_forward_claim_uses_configured_peer_token_and_writes_json_status(
    tmp_path, monkeypatch, capsys
):
    config_path, claim_path, _token_path = _setup(tmp_path)
    calls = []

    async def forward(request, **kwargs):
        calls.append((request, kwargs))
        return _granted()

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    assert cli.main(_argv(config_path, claim_path, "--json")) == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)

    assert output["granted"] is True
    assert output["counters"]["forwarded"] == output["counters"]["granted"] == 1
    assert "OWNER-SECRET" not in captured.out + captured.err
    request, kwargs = calls[0]
    assert request.claim == {"note": "operator", "ttl": 60, "task_id": "t1"}
    assert kwargs["token"] == "OWNER-SECRET"
    assert kwargs["uri"] == "ws://owner:8876"

    state_dir = tmp_path / "state"
    assert cli.main(["forward", "status", "--state-dir", str(state_dir), "--json"]) == 0
    status_output = capsys.readouterr().out
    status = json.loads(status_output)
    assert status["counters"]["forwarded"] == 1
    assert status["counters"]["granted"] == 1
    assert "OWNER-SECRET" not in status_output


def test_transport_retry_and_authoritative_denial_update_cumulative_status(
    tmp_path, monkeypatch, capsys
):
    config_path, claim_path, _token_path = _setup(tmp_path)
    script = [
        ClaimForwardError("temporary"),
        _granted(),
        ClaimForwardResult(
            granted=False,
            task_id="t1",
            namespace="PROJ",
            owner_hub_id="owner",
            detail="held",
            grant=None,
        ),
    ]

    async def forward(_request, **_kwargs):
        outcome = script.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    assert cli.main(_argv(config_path, claim_path, "--initial-backoff", "0.001")) == 0
    capsys.readouterr()
    assert cli.main(_argv(config_path, claim_path)) == 1
    human = capsys.readouterr().out
    assert "denied: task='t1'" in human

    assert cli.main(["forward", "status", "--state-dir", str(tmp_path / "state")]) == 0
    status = capsys.readouterr().out
    assert "forwarded=2" in status
    assert "granted=1" in status
    assert "denied=1" in status
    assert "retries=1" in status


def test_reflected_token_exhaustion_is_redacted_and_counted(tmp_path, monkeypatch, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)

    async def forward(_request, **_kwargs):
        raise ClaimForwardError("owner reflected OWNER-SECRET")

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    assert cli.main(_argv(config_path, claim_path, "--attempts", "1")) == 1
    diagnostic = capsys.readouterr().err
    assert "OWNER-SECRET" not in diagnostic
    assert "<redacted>" in diagnostic

    assert cli.main(["forward", "status", "--state-dir", str(tmp_path / "state"), "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["counters"]["failed"] == 1


def test_configured_claim_trust_builds_a_real_pinned_connector(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    certificate = make_certificate(tmp_path)
    private_key = certificate.with_suffix(".key")
    certificate.chmod(0o600)
    private_key.chmod(0o600)
    store = make_federation_store(tmp_path, certificate)
    trust = write_trust_file(tmp_path, certificate, peer_id="owner")
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["peers"][0]["trust"] = {
        "config": str(trust),
        "federation_store": str(store),
    }
    config["peers"][0]["client_certificate_file"] = str(certificate)
    config["peers"][0]["client_key_file"] = str(private_key)
    config_path.write_text(json.dumps(config), encoding="utf-8")

    assert cli.main(_argv(config_path, claim_path, "--attempts", "1")) == 1
    diagnostic = capsys.readouterr().err
    assert "over wss://" in diagnostic
    assert "OWNER-SECRET" not in diagnostic


def test_mismatched_owner_verdict_fails_closed_and_is_counted(tmp_path, monkeypatch, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path, with_token=False)

    async def forward(_request, **_kwargs):
        result = _granted()
        return ClaimForwardResult(
            granted=result.granted,
            task_id=result.task_id,
            namespace=result.namespace,
            owner_hub_id="impostor",
            detail=result.detail,
            grant=result.grant,
        )

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "unexpected hub" in capsys.readouterr().err

    assert cli.main(["forward", "status", "--state-dir", str(tmp_path / "state"), "--json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["counters"]["failed"] == 1


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda config, claim: config["peers"].clear(), "non-empty list"),
        (lambda config, claim: config["peers"][0].update(id="other"), "no peer 'owner'"),
        (lambda config, claim: claim.update(task_id="different"), "does not match"),
    ],
)
def test_invalid_config_or_claim_input_fails_without_status(tmp_path, capsys, mutate, match):
    config_path, claim_path, _token_path = _setup(tmp_path)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    claim = json.loads(claim_path.read_text(encoding="utf-8"))
    mutate(config, claim)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    claim_path.write_text(json.dumps(claim), encoding="utf-8")

    assert cli.main(_argv(config_path, claim_path)) == 2
    assert match in capsys.readouterr().err
    assert not (tmp_path / "state/claim-forward-status.json").exists()


@pytest.mark.parametrize("raw", ["[1]", "{"])
def test_claim_file_must_be_a_json_object(tmp_path, capsys, raw):
    config_path, claim_path, _token_path = _setup(tmp_path)
    claim_path.write_text(raw, encoding="utf-8")

    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "claim file" in capsys.readouterr().err


def test_duplicate_and_oversized_claim_files_fail_before_forwarding(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    claim_path.write_text('{"note":"first","note":"second"}', encoding="utf-8")
    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "repeats JSON field" in capsys.readouterr().err

    claim_path.write_bytes(b"{" + b" " * claim_forward_cli.MAX_CLAIM_FILE_BYTES)
    assert cli.main(_argv(config_path, claim_path)) == 2
    assert f"exceeds {claim_forward_cli.MAX_CLAIM_FILE_BYTES} bytes" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        ('{"nested":' * 12_000 + "0" + "}" * 12_000, "supported JSON nesting"),
        ('{"nested":' * 70 + "0" + "}" * 70, "JSON depth bound"),
        (json.dumps({"items": [0] * 4_097}), "JSON bound"),
    ],
)
def test_structurally_unbounded_claim_files_fail_without_status_or_transport(
    tmp_path, capsys, raw, match
):
    config_path, claim_path, _token_path = _setup(tmp_path, with_token=False)
    claim_path.write_text(raw, encoding="utf-8")

    assert cli.main(_argv(config_path, claim_path)) == 2
    diagnostic = capsys.readouterr().err
    assert match in diagnostic
    assert not (tmp_path / "state").exists()


def test_sub_limit_claim_file_cannot_expand_past_wire_bound(tmp_path, monkeypatch, capsys):
    forwarded = []

    async def record_forward(*_args, **_kwargs):
        forwarded.append(True)
        raise AssertionError("over-bound request reached transport")

    monkeypatch.setattr(claim_forward_cli, "forward_claim", record_forward)
    config_path, claim_path, _token_path = _setup(tmp_path, with_token=False)
    claim_path.write_text(
        json.dumps({"blob": "x" * (claim_forward_cli.MAX_CLAIM_FILE_BYTES - 64)}),
        encoding="utf-8",
    )
    assert claim_path.stat().st_size <= claim_forward_cli.MAX_CLAIM_FILE_BYTES

    assert cli.main(_argv(config_path, claim_path)) == 2
    diagnostic = capsys.readouterr().err
    assert "byte JSON bound" in diagnostic
    assert forwarded == []
    assert not (tmp_path / "state").exists()


def test_claim_file_symlink_is_rejected_before_forwarding(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    target = tmp_path / "service-readable.json"
    target.write_text('{"note":"must not be forwarded through a link"}', encoding="utf-8")
    claim_path.unlink()
    claim_path.symlink_to(target)

    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "claim file is unavailable" in capsys.readouterr().err
    assert not (tmp_path / "state/claim-forward-status.json").exists()


def test_claim_file_fifo_is_rejected_without_blocking(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    claim_path.unlink()
    os.mkfifo(claim_path)

    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "claim file must be a regular file" in capsys.readouterr().err
    assert not (tmp_path / "state/claim-forward-status.json").exists()


def test_missing_claim_file_and_invalid_policy_are_safe(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    claim_path.unlink()
    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "claim file is unavailable" in capsys.readouterr().err

    claim_path.write_text("{}", encoding="utf-8")
    assert cli.main(_argv(config_path, claim_path, "--attempts", "0")) == 2
    assert "attempts" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "match"),
    [
        (["--attempts", "0"], "attempts must be >= 1"),
        (["--initial-backoff", "nan"], "initial_backoff must be positive and finite"),
        (["--backoff-factor", "inf"], "factor must be finite and >= 1"),
        (["--max-backoff", "0"], "max_backoff must be finite"),
        (["--timeout", "nan"], "timeout must be a positive finite number"),
    ],
)
def test_local_timing_errors_precede_licence_input(tmp_path, capsys, extra, match):
    config_path, claim_path, _token_path = _setup(tmp_path)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["licence_trust_store"] = str(tmp_path / "missing-trust.json")
    config_path.write_text(json.dumps(config), encoding="utf-8")

    assert cli.main(_argv(config_path, claim_path, *extra)) == 2
    diagnostic = capsys.readouterr().err
    assert match in diagnostic
    assert "licence trust store" not in diagnostic
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize("option", ["--peer", "--namespace", "--claimant", "--task-id"])
def test_blank_identifiers_precede_config_and_licence_input(tmp_path, capsys, option):
    config_path, claim_path, _token_path = _setup(tmp_path)
    config_path.unlink()
    argv = _argv(config_path, claim_path)
    argv[argv.index(option) + 1] = " "

    assert cli.main(argv) == 2
    assert capsys.readouterr().err == f"error: {option} must be non-empty\n"
    assert not (tmp_path / "state").exists()


def test_absent_peer_precedes_licence_input(tmp_path, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config["licence_trust_store"] = str(tmp_path / "missing-trust.json")
    config_path.write_text(json.dumps(config), encoding="utf-8")
    argv = _argv(config_path, claim_path)
    argv[argv.index("--peer") + 1] = "absent"

    assert cli.main(argv) == 2
    assert capsys.readouterr().err == "error: fleet config has no peer 'absent'\n"
    assert not (tmp_path / "state").exists()


def test_status_before_first_forward_and_corruption_are_reported(tmp_path, capsys):
    state_dir = tmp_path / "state"
    assert cli.main(["forward", "status", "--state-dir", str(state_dir)]) == 1
    assert "no claim-forward status" in capsys.readouterr().err

    state_dir.mkdir(mode=0o700)
    status = state_dir / "claim-forward-status.json"
    status.write_text("{", encoding="utf-8")
    status.chmod(0o600)
    assert cli.main(["forward", "status", "--state-dir", str(state_dir)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_status_write_failure_overrides_success(tmp_path, monkeypatch, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path, with_token=False)

    async def forward(_request, **_kwargs):
        return _granted()

    def fail_status(_state_dir, _metrics):
        raise claim_forward_cli.ForwardStatusError("status write failed")

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    monkeypatch.setattr(claim_forward_cli, "record_forward_metrics", fail_status)
    assert cli.main(_argv(config_path, claim_path)) == 2
    assert "status write failed" in capsys.readouterr().err


def test_status_commit_ambiguity_warns_without_inviting_claim_retry(tmp_path, monkeypatch, capsys):
    config_path, claim_path, _token_path = _setup(tmp_path, with_token=False)

    async def forward(_request, **_kwargs):
        return _granted()

    def ambiguous_status(_state_dir, _metrics):
        raise claim_forward_cli.ForwardStatusCommitAmbiguousError(
            "status replaced; do not retry blindly"
        )

    monkeypatch.setattr(claim_forward_cli, "forward_claim", forward)
    monkeypatch.setattr(claim_forward_cli, "record_forward_metrics", ambiguous_status)

    assert cli.main(_argv(config_path, claim_path, "--json")) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["granted"] is True
    assert captured.err == "warning: status replaced; do not retry blindly\n"
