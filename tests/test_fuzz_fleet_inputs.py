# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fuzz harness tests
"""Hold the fuzz harness to its targets, its oracles, its seeds and its entry points."""

from __future__ import annotations

import hashlib
import importlib
import runpy
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from synapse_channel.federation_api.models import StoredEvent
from tools import fuzz_fleet_inputs as TOOL

from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal, encode_event_batch

ROOT = Path(__file__).parents[1]


def _at(target: int, body: bytes) -> bytes:
    return bytes([target]) + body


def _signed() -> bytes:
    signed = TOOL.sign(TOOL.licence())
    assert signed is not None
    return TOOL._json(signed)


def test_the_seed_corpus_reaches_every_target_without_a_crash() -> None:
    result = TOOL.run_seed_corpus()
    assert result == TOOL.FuzzSmokeResult(total=30, accepted=8, rejected=22, crashed=0)
    assert {seed[0] % 4 for seed in TOOL.seed_inputs() if seed} == {0, 1, 2, 3}


@pytest.mark.parametrize(
    ("data", "accepted"),
    [
        (_at(TOOL.LICENCE_FILE, _signed()), True),
        (_at(TOOL.LICENCE_FILE + 4, _signed()), True),
        (_at(TOOL.LICENCE_FILE, _signed().replace(b'"team"', b'"enterprise"')), False),
        (_at(TOOL.TRUST_STORE, TOOL._json(TOOL.trust_store())), True),
        (_at(TOOL.TRUST_STORE, TOOL._json(TOOL.trust_store(revoked=True))), False),
        (_at(TOOL.SIGNED_LICENCE, TOOL._json(TOOL.licence(tier="enterprise"))), True),
        (_at(TOOL.SIGNED_LICENCE, TOOL._json(TOOL.licence(expires_at=TOOL.NOW - 301))), False),
        (_at(TOOL.SIGNED_LICENCE, b"9" * 5000), False),
        (_at(TOOL.JOURNAL, TOOL._journal()), True),
        (_at(TOOL.JOURNAL, b"{"), False),
        (b"", False),
    ],
    ids=[
        "licence",
        "selector-wraps",
        "tampered",
        "trust",
        "revoked",
        "re-signed",
        "expired",
        "huge-int",
        "journal",
        "broken-journal",
        "empty",
    ],
)
def test_each_target_accepts_valid_input_and_rejects_the_rest(data: bytes, accepted: bool) -> None:
    assert TOOL.check_one_input(data) is accepted


def test_signing_needs_a_signature_object_and_canonical_data() -> None:
    assert TOOL.sign({"no": "signature"}) is None
    assert TOOL.sign({"signature": {}, "n": float("nan")}) is None
    signed = TOOL.sign({"signature": {"value": "old", "key_id": "k"}, "n": 1})
    assert signed is not None
    envelope = signed["signature"]
    assert isinstance(envelope, dict) and envelope["key_id"] == "k" and envelope["value"] != "old"


@pytest.mark.parametrize("data", [b"{", b"[1]", b'{"x": NaN}', b'{"x": Infinity}', b"[" * 100_000])
def test_only_a_json_object_is_signed(data: bytes) -> None:
    assert TOOL._signed_object(data) is None


def test_a_journal_that_will_not_encode_again_is_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(peer: str, events: Sequence[StoredEvent], *, after_seq: int) -> tuple[bytes, int]:
        raise JournalIntegrityError("refused")

    data = _at(TOOL.JOURNAL, TOOL._journal())
    monkeypatch.setattr(TOOL, "encode_event_batch", refuse)
    with pytest.raises(TOOL.FuzzFinding, match="does not encode again"):
        TOOL.check_one_input(data)


@pytest.mark.parametrize("break_", ["events", "tail"])
def test_a_journal_that_changes_in_the_round_trip_is_a_finding(
    monkeypatch: pytest.MonkeyPatch, break_: str
) -> None:
    data = _at(TOOL.JOURNAL, TOOL._journal())
    calls: list[bytes] = []

    def decode_twice(peer: str, raw: bytes) -> list[StoredEvent]:
        calls.append(raw)
        events = decode_journal(peer, raw)
        return events[:-1] if break_ == "events" and len(calls) == 2 else events

    def shifted(peer: str, events: Sequence[StoredEvent], *, after_seq: int) -> tuple[bytes, int]:
        raw, last = encode_event_batch(peer, events, after_seq=after_seq)
        return raw, last + (1 if break_ == "tail" else 0)

    monkeypatch.setattr(TOOL, "decode_journal", decode_twice)
    monkeypatch.setattr(TOOL, "encode_event_batch", shifted)
    with pytest.raises(TOOL.FuzzFinding, match="does not survive"):
        TOOL.check_one_input(data)


def test_any_other_exception_counts_as_a_crash() -> None:
    def explode(data: bytes) -> bool:
        raise KeyError(data)

    result = TOOL.run_seed_corpus([b"a", b"b"], explode)
    assert result == TOOL.FuzzSmokeResult(total=2, accepted=0, rejected=0, crashed=2)


def test_the_atheris_callback_runs_one_input(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytes] = []

    def check(data: bytes) -> bool:
        seen.append(data)
        return True

    monkeypatch.setattr(TOOL, "check_one_input", check)
    TOOL.fuzz_one_input(b"\x03")
    assert seen == [b"\x03"]


def test_the_seeds_are_written_by_digest(tmp_path: Path) -> None:
    count = TOOL.write_seeds(tmp_path / "corpus")
    written = sorted((tmp_path / "corpus").iterdir())
    assert count == len(TOOL.seed_inputs()) == len(written)
    for path in written:
        assert path.name == hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_command_runs_the_seeds_and_writes_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert TOOL.main(["--smoke"]) == 0
    assert "crashed=0" in capsys.readouterr().out
    assert TOOL.main(["--write-seeds", str(tmp_path)]) == 0
    assert "wrote 30" in capsys.readouterr().out
    monkeypatch.setattr(TOOL, "run_seed_corpus", lambda: TOOL.FuzzSmokeResult(1, 0, 0, 1))
    assert TOOL.main(["--smoke"]) == 1


def test_fuzzing_without_atheris_explains_how(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def missing(name: str) -> ModuleType:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(importlib, "import_module", missing)
    assert TOOL.main([]) == 2
    assert "Atheris is not installed" in capsys.readouterr().err


def test_fuzzing_with_atheris_instruments_then_fuzzes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []
    fake = SimpleNamespace(
        instrument_all=lambda: calls.append("instrument"),
        Setup=lambda argv, callback: calls.append((argv, callback)),
        Fuzz=lambda: calls.append("fuzz"),
    )
    monkeypatch.setattr(importlib, "import_module", lambda name: fake)
    assert TOOL.main(["-runs=1"]) == 0
    assert calls[0] == "instrument" and calls[2] == "fuzz"
    assert calls[1] == (
        [str(ROOT / "tools" / "fuzz_fleet_inputs.py"), "-runs=1"],
        TOOL.fuzz_one_input,
    )


def test_the_script_runs_the_seeds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["fuzz_fleet_inputs.py", "--smoke"])
    with pytest.raises(SystemExit) as raised:
        runpy.run_path(str(ROOT / "tools" / "fuzz_fleet_inputs.py"), run_name="__main__")
    assert raised.value.code == 0
