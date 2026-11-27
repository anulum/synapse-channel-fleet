# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — provenance input tests
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import TypedDict, cast

import pytest

ROOT = Path(__file__).parents[1]


class _Digest(TypedDict):
    sha256: str


class _Subject(TypedDict):
    name: str
    digest: _Digest


class _ResolvedDependency(TypedDict):
    uri: str
    digest: _Digest


class _BuildDefinition(TypedDict):
    resolvedDependencies: list[_ResolvedDependency]


class _Predicate(TypedDict):
    buildDefinition: _BuildDefinition


class _Statement(TypedDict):
    subject: list[_Subject]
    predicate: _Predicate


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("build_provenance_input")
ProvenanceInputError = TOOL.ProvenanceInputError
build_statement = TOOL.build_statement
main = TOOL.main
write_statement = TOOL.write_statement

CORE_DIGEST = "7a17ac87cde682eed37a597655b21c59a6e02a28c55c709e4dc3a2cdc08e6c85"
SOURCE_SHA = "1b2226b85c693b89ac2063e867c2687dce0168c3"


def _statement(artifacts: list[Path]) -> _Statement:
    return cast(
        _Statement,
        build_statement(
            repository="https://github.com/anulum/synapse-channel-fleet",
            source_ref="refs/heads/main",
            source_sha=SOURCE_SHA,
            workflow_ref=(
                "anulum/synapse-channel-fleet/.github/workflows/supply-chain.yml@refs/heads/main"
            ),
            runner_os="Linux",
            python_version="3.12.3",
            core_version="0.99.50",
            core_wheel_sha256=CORE_DIGEST,
            artifacts=artifacts,
        ),
    )


def test_statement_is_sorted_and_binds_exact_artifacts(tmp_path: Path) -> None:
    wheel = tmp_path / "z.whl"
    sdist = tmp_path / "a.tar.gz"
    wheel.write_bytes(b"wheel")
    sdist.write_bytes(b"sdist")

    statement = _statement([wheel, sdist])
    subjects = statement["subject"]

    assert isinstance(subjects, list)
    assert [subject["name"] for subject in subjects] == ["a.tar.gz", "z.whl"]
    assert subjects[0]["digest"]["sha256"] == hashlib.sha256(b"sdist").hexdigest()
    predicate = statement["predicate"]
    assert predicate["buildDefinition"]["resolvedDependencies"] == [
        {
            "uri": "pkg:pypi/synapse-channel@0.99.50",
            "digest": {"sha256": CORE_DIGEST},
        }
    ]


def test_statement_refuses_symlinks_duplicate_names_and_bad_hashes(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    symlink = tmp_path / "link.whl"
    symlink.symlink_to(artifact)
    with pytest.raises(ProvenanceInputError, match="non-symlink"):
        _statement([symlink])

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    duplicate = other_dir / artifact.name
    duplicate.write_bytes(b"other")
    with pytest.raises(ProvenanceInputError, match="basenames"):
        _statement([artifact, duplicate])

    with pytest.raises(ProvenanceInputError, match="Core wheel"):
        build_statement(
            repository="https://example.invalid/repo",
            source_ref="refs/heads/main",
            source_sha=SOURCE_SHA,
            workflow_ref="workflow",
            runner_os="Linux",
            python_version="3.12",
            core_version="0.99.50",
            core_wheel_sha256="bad",
            artifacts=[artifact],
        )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("repository", "", "1..512"),
        ("source_ref", "refs/heads/main\nunsafe", "control"),
        ("source_sha", "A" * 40, "source SHA"),
        ("artifacts", [], "at least one"),
    ],
)
def test_statement_refuses_malformed_bounded_inputs(
    tmp_path: Path,
    field: str,
    value: object,
    message: str,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    arguments: dict[str, object] = {
        "repository": "https://github.com/anulum/synapse-channel-fleet",
        "source_ref": "refs/heads/main",
        "source_sha": SOURCE_SHA,
        "workflow_ref": "workflow",
        "runner_os": "Linux",
        "python_version": "3.12.3",
        "core_version": "0.99.50",
        "core_wheel_sha256": CORE_DIGEST,
        "artifacts": [artifact],
    }
    arguments[field] = value

    with pytest.raises(ProvenanceInputError, match=message):
        build_statement(**arguments)


def test_statement_refuses_oversized_artifact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    monkeypatch.setattr(TOOL, "MAX_ARTIFACT_BYTES", 1)

    with pytest.raises(ProvenanceInputError, match="exceeds"):
        _statement([artifact])


def test_output_is_owner_only_new_only_and_valid_json(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "evidence" / "provenance.json"

    write_statement(output, _statement([artifact]))

    assert output.stat().st_mode & 0o777 == 0o600
    assert json.loads(output.read_text(encoding="utf-8"))["_type"].endswith("Statement/v1")
    with pytest.raises(FileExistsError):
        write_statement(output, _statement([artifact]))


def test_output_cleanup_removes_partial_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "provenance.json"

    def fail_dump(*args: object, **kwargs: object) -> None:
        raise TypeError("synthetic serialization failure")

    monkeypatch.setattr(TOOL.json, "dump", fail_dump)
    with pytest.raises(TypeError, match="synthetic"):
        write_statement(output, _statement([artifact]))
    assert not output.exists()


def test_cli_writes_the_statement(tmp_path: Path) -> None:
    artifact = tmp_path / "artifact.whl"
    artifact.write_bytes(b"wheel")
    output = tmp_path / "provenance.json"

    assert (
        main(
            [
                "--repository",
                "https://github.com/anulum/synapse-channel-fleet",
                "--source-ref",
                "refs/heads/main",
                "--source-sha",
                SOURCE_SHA,
                "--workflow-ref",
                "workflow",
                "--runner-os",
                "Linux",
                "--python-version",
                "3.12.3",
                "--core-version",
                "0.99.50",
                "--core-wheel-sha256",
                CORE_DIGEST,
                "--artifact",
                str(artifact),
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert output.is_file()


def test_cli_reports_invalid_artifact(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--repository",
                "https://github.com/anulum/synapse-channel-fleet",
                "--source-ref",
                "refs/heads/main",
                "--source-sha",
                SOURCE_SHA,
                "--workflow-ref",
                "workflow",
                "--runner-os",
                "Linux",
                "--python-version",
                "3.12.3",
                "--core-version",
                "0.99.50",
                "--core-wheel-sha256",
                CORE_DIGEST,
                "--artifact",
                str(tmp_path / "missing.whl"),
                "--output",
                str(tmp_path / "provenance.json"),
            ]
        )

    assert exc.value.code == 2
    assert "regular non-symlink" in capsys.readouterr().err


def _write_ed25519_pair(directory: Path, stem: str = "release") -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
    priv_path = directory / f"{stem}.pem"
    priv_path.write_bytes(pem)
    priv_path.chmod(0o600)
    pub_path = directory / f"{stem}.pub"
    pub_path.write_text(
        json.dumps(
            {
                "version": 1,
                "algorithm": "ed25519",
                "key_id": key_id,
                "public_key": pub_raw.hex(),
            }
        ),
        encoding="utf-8",
    )
    pub_path.chmod(0o600)
    return priv_path, pub_path


def test_dsse_signing_and_cli_verification_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    # Pin exact DSSE v1 PAE wire format independently of helper implementation.
    assert (
        TOOL.dsse_pae("application/vnd.in-toto+json", b'{"a":1}')
        == b'DSSEv1 28 application/vnd.in-toto+json 7 {"a":1}'
    )

    artifact = tmp_path / "fleet.whl"
    artifact.write_bytes(b"wheel-bytes")
    statement_path = tmp_path / "provenance-input.json"
    dsse_path = tmp_path / "provenance.dsse.json"
    priv_path, pub_path = _write_ed25519_pair(tmp_path, "release")

    assert (
        main(
            [
                "--repository",
                "https://github.com/anulum/synapse-channel-fleet",
                "--source-ref",
                "refs/heads/main",
                "--source-sha",
                SOURCE_SHA,
                "--workflow-ref",
                "workflow",
                "--runner-os",
                "Linux",
                "--python-version",
                "3.12.3",
                "--core-version",
                "0.99.64",
                "--core-wheel-sha256",
                CORE_DIGEST,
                "--artifact",
                str(artifact),
                "--output",
                str(statement_path),
                "--signing-key",
                str(priv_path),
                "--dsse-output",
                str(dsse_path),
            ]
        )
        == 0
    )
    assert statement_path.is_file() and dsse_path.is_file()
    assert dsse_path.stat().st_mode & 0o777 == 0o600

    # Independently verify the emitted DSSE v1 signature with raw Ed25519 + spec PAE.
    env_doc = json.loads(dsse_path.read_text(encoding="utf-8"))
    pub_doc = json.loads(pub_path.read_text(encoding="utf-8"))
    raw_payload = base64.b64decode(env_doc["payload"], validate=True)
    raw_sig = base64.b64decode(env_doc["signatures"][0]["sig"], validate=True)
    independent_pae = (
        b"DSSEv1 28 application/vnd.in-toto+json "
        + str(len(raw_payload)).encode("ascii")
        + b" "
        + raw_payload
    )
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_doc["public_key"])).verify(
        raw_sig,
        independent_pae,
    )

    assert (
        main(
            [
                "--verify-dsse",
                str(dsse_path),
                "--verification-key",
                str(pub_path),
            ]
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["verified"] is True
    assert verified["subject"][0]["name"] == "fleet.whl"


def test_dsse_signing_and_verification_refuse_every_tamper_and_key_defect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    artifact = tmp_path / "fleet.whl"
    artifact.write_bytes(b"wheel")
    stmt = _statement([artifact])
    priv_path, pub_path = _write_ed25519_pair(tmp_path, "primary")
    _other_priv, other_pub = _write_ed25519_pair(tmp_path, "other")

    # Signing key defects: permissions, bad PEM, non-Ed25519, oversized, symlink
    wide_key = tmp_path / "wide.pem"
    wide_key.write_bytes(priv_path.read_bytes())
    wide_key.chmod(0o644)
    with pytest.raises(ProvenanceInputError, match="owner-only"):
        TOOL.sign_statement_dsse(stmt, signing_key_path=wide_key)

    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_bytes(b"not-a-pem")
    bad_pem.chmod(0o600)
    with pytest.raises(ProvenanceInputError, match="valid PEM"):
        TOOL.sign_statement_dsse(stmt, signing_key_path=bad_pem)

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_path = tmp_path / "rsa.pem"
    rsa_path.write_bytes(
        rsa_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    rsa_path.chmod(0o600)
    with pytest.raises(ProvenanceInputError, match="Ed25519"):
        TOOL.sign_statement_dsse(stmt, signing_key_path=rsa_path)

    with monkeypatch.context() as ctx:
        ctx.setattr(TOOL, "MAX_KEY_BYTES", 4)
        with pytest.raises(ProvenanceInputError, match="exceeds"):
            TOOL.sign_statement_dsse(stmt, signing_key_path=priv_path)

    sym_key = tmp_path / "sym.pem"
    sym_key.symlink_to(priv_path)
    with pytest.raises(ProvenanceInputError, match="non-symlink"):
        TOOL.sign_statement_dsse(stmt, signing_key_path=sym_key)

    # Verification key defects (incl. duplicate JSON keys and NaN)
    for name, body, match in (
        ("badjson.pub", "{", "valid UTF-8 JSON"),
        ("dup.pub", '{"algorithm":"ed25519","algorithm":"ed25519"}', "duplicate JSON"),
        ("nan.pub", '{"algorithm":NaN}', "non-finite JSON"),
        ("list.pub", "[]", "JSON object"),
        ("alg.pub", json.dumps({"algorithm": "rsa"}), "ed25519"),
        ("nonhex.pub", json.dumps({"algorithm": "ed25519", "public_key": 7}), "must be hex"),
        ("badhex.pub", json.dumps({"algorithm": "ed25519", "public_key": "zz"}), "must be hex"),
        ("short.pub", json.dumps({"algorithm": "ed25519", "public_key": "aa"}), "32 bytes"),
        (
            "wrongid.pub",
            json.dumps(
                {
                    "algorithm": "ed25519",
                    "public_key": "00" * 32,
                    "key_id": "0000000000000000",
                }
            ),
            "does not match",
        ),
    ):
        bad_pub = tmp_path / name
        bad_pub.write_text(body, encoding="utf-8")
        with pytest.raises(ProvenanceInputError, match=match):
            TOOL.verify_statement_dsse({}, verification_key_path=bad_pub)

    # Envelope defects
    envelope = TOOL.sign_statement_dsse(stmt, signing_key_path=priv_path)
    assert TOOL.verify_statement_dsse(envelope, verification_key_path=pub_path) == stmt

    with pytest.raises(ProvenanceInputError, match="fields are invalid"):
        TOOL.verify_statement_dsse({"payload": "x"}, verification_key_path=pub_path)
    with pytest.raises(ProvenanceInputError, match="payloadType"):
        TOOL.verify_statement_dsse(
            {**envelope, "payloadType": "text/plain"},
            verification_key_path=pub_path,
        )
    with pytest.raises(ProvenanceInputError, match="non-empty base64"):
        TOOL.verify_statement_dsse({**envelope, "payload": ""}, verification_key_path=pub_path)
    with pytest.raises(ProvenanceInputError, match="valid base64"):
        TOOL.verify_statement_dsse({**envelope, "payload": "!!!"}, verification_key_path=pub_path)
    with pytest.raises(ProvenanceInputError, match="at least one signature"):
        TOOL.verify_statement_dsse({**envelope, "signatures": []}, verification_key_path=pub_path)
    with pytest.raises(ProvenanceInputError, match="malformed"):
        TOOL.verify_statement_dsse({**envelope, "signatures": [{}]}, verification_key_path=pub_path)

    sig_keyid = envelope["signatures"][0]["keyid"]
    with pytest.raises(ProvenanceInputError, match="non-empty string"):
        TOOL.verify_statement_dsse(
            {**envelope, "signatures": [{"keyid": "", "sig": "AA=="}]},
            verification_key_path=pub_path,
        )
    with pytest.raises(ProvenanceInputError, match="duplicate keyid"):
        TOOL.verify_statement_dsse(
            {
                **envelope,
                "signatures": [envelope["signatures"][0], envelope["signatures"][0]],
            },
            verification_key_path=pub_path,
        )
    with pytest.raises(ProvenanceInputError, match="non-empty base64"):
        TOOL.verify_statement_dsse(
            {**envelope, "signatures": [{"keyid": sig_keyid, "sig": ""}]},
            verification_key_path=pub_path,
        )
    with pytest.raises(ProvenanceInputError, match="valid base64"):
        TOOL.verify_statement_dsse(
            {**envelope, "signatures": [{"keyid": sig_keyid, "sig": "!!!"}]},
            verification_key_path=pub_path,
        )
    with pytest.raises(ProvenanceInputError, match="no signature for trusted key"):
        TOOL.verify_statement_dsse(envelope, verification_key_path=other_pub)

    # Multi-signature envelope skips non-matching keyid and verifies matching keyid
    multi = {
        **envelope,
        "signatures": [
            {"keyid": "ffffffffffffffff", "sig": "AA=="},
            envelope["signatures"][0],
        ],
    }
    assert TOOL.verify_statement_dsse(multi, verification_key_path=pub_path) == stmt

    # Trailing malformed signature entry after a matching keyid still fails closed
    trailing_malformed = {
        **envelope,
        "signatures": [envelope["signatures"][0], {}],
    }
    with pytest.raises(ProvenanceInputError, match="malformed"):
        TOOL.verify_statement_dsse(trailing_malformed, verification_key_path=pub_path)

    # Invalid Ed25519 signature fails closed
    bad_sig = {**envelope, "signatures": [{"keyid": sig_keyid, "sig": "AA" * 44}]}
    with pytest.raises(ProvenanceInputError, match="signature verification failed"):
        TOOL.verify_statement_dsse(bad_sig, verification_key_path=pub_path)

    # Valid signature over non-JSON, non-object JSON, duplicate-key JSON, and non-SLSA JSON fails
    loaded_priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    assert isinstance(loaded_priv, Ed25519PrivateKey)
    for bad_payload, match in (
        (b"{not-json", "UTF-8 JSON"),
        (b"[]", "JSON object"),
        (b'{"_type":"a","_type":"b"}', "duplicate JSON"),
        (b'{"_type":"wrong","predicateType":"wrong"}', "SLSA v1"),
    ):
        sig = loaded_priv.sign(TOOL.dsse_pae(TOOL.DSSE_PAYLOAD_TYPE, bad_payload))
        forged = {
            "payloadType": TOOL.DSSE_PAYLOAD_TYPE,
            "payload": base64.b64encode(bad_payload).decode("ascii"),
            "signatures": [{"keyid": sig_keyid, "sig": base64.b64encode(sig).decode("ascii")}],
        }
        with pytest.raises(ProvenanceInputError, match=match):
            TOOL.verify_statement_dsse(forged, verification_key_path=pub_path)

    # verify_dsse_file defects
    bad_env_file = tmp_path / "bad.dsse.json"
    bad_env_file.write_text("{", encoding="utf-8")
    with pytest.raises(ProvenanceInputError, match="valid UTF-8 JSON"):
        TOOL.verify_dsse_file(bad_env_file, verification_key_path=pub_path)

    list_env_file = tmp_path / "list.dsse.json"
    list_env_file.write_text("[]", encoding="utf-8")
    with pytest.raises(ProvenanceInputError, match="JSON object"):
        TOOL.verify_dsse_file(list_env_file, verification_key_path=pub_path)

    # CLI argument contract errors (with full build args so pairing check is truly pinned)
    base_build_args = [
        "--repository",
        "https://github.com/anulum/synapse-channel-fleet",
        "--source-ref",
        "refs/heads/main",
        "--source-sha",
        SOURCE_SHA,
        "--workflow-ref",
        "workflow",
        "--runner-os",
        "Linux",
        "--python-version",
        "3.12.3",
        "--core-version",
        "0.99.64",
        "--core-wheel-sha256",
        CORE_DIGEST,
        "--artifact",
        str(artifact),
        "--output",
        str(tmp_path / "out_unpaired.json"),
    ]
    with pytest.raises(SystemExit) as e1:
        main(["--verify-dsse", str(bad_env_file)])
    assert e1.value.code == 2
    assert "--verification-key" in capsys.readouterr().err

    with pytest.raises(SystemExit) as e_mix:
        main(
            [
                "--verify-dsse",
                str(bad_env_file),
                "--verification-key",
                str(pub_path),
                "--output",
                str(tmp_path / "mix.json"),
            ]
        )
    assert e_mix.value.code == 2
    assert "cannot be combined" in capsys.readouterr().err

    with pytest.raises(SystemExit) as e2:
        main([*base_build_args, "--signing-key", str(priv_path)])
    assert e2.value.code == 2
    assert "supplied together" in capsys.readouterr().err
    assert not (tmp_path / "out_unpaired.json").exists()

    with pytest.raises(SystemExit) as e2b:
        main([*base_build_args, "--dsse-output", str(tmp_path / "only.dsse.json")])
    assert e2b.value.code == 2
    assert "supplied together" in capsys.readouterr().err

    same_out = tmp_path / "same.json"
    with pytest.raises(SystemExit) as e_same:
        main(
            [
                *base_build_args[:-1],
                str(same_out),
                "--signing-key",
                str(priv_path),
                "--dsse-output",
                str(same_out),
            ]
        )
    assert e_same.value.code == 2
    assert "distinct paths" in capsys.readouterr().err
    assert not same_out.exists()

    # Failed signing leaves zero stray unsigned output file behind
    atomic_out = tmp_path / "atomic_stmt.json"
    atomic_dsse = tmp_path / "atomic.dsse.json"
    with pytest.raises(SystemExit) as e_bad_sign:
        main(
            [
                *base_build_args[:-1],
                str(atomic_out),
                "--signing-key",
                str(wide_key),
                "--dsse-output",
                str(atomic_dsse),
            ]
        )
    assert e_bad_sign.value.code == 2
    assert "owner-only" in capsys.readouterr().err
    assert not atomic_out.exists() and not atomic_dsse.exists()

    with pytest.raises(SystemExit) as e3:
        main([])
    assert e3.value.code == 2
    assert "missing required build arguments" in capsys.readouterr().err
