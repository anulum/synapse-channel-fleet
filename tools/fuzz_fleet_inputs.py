# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — coverage-guided fuzz harness for licences and peer journals
"""Fuzz Fleet's untrusted-input decoders: offline licences and peer journals.

The first input byte chooses the target, modulo four, and the rest is its input:

0. a licence file, verified against a fixed trust store;
1. a trust store, against a fixed signed licence;
2. JSON whose object the harness signs with the fixed key before verification,
   so the fuzzer reaches the scope checks behind the signature;
3. a peer journal: whatever decodes must encode again and decode to the same
   events.

``LicenceError`` and ``JournalIntegrityError`` are the expected rejections. Any
other exception, and a journal that does not survive the round trip, is a
finding.

Run the deterministic seed corpus with::

    PYTHONPATH=src python tools/fuzz_fleet_inputs.py --smoke

Write the seeds as a ClusterFuzzLite corpus with::

    PYTHONPATH=src python tools/fuzz_fleet_inputs.py --write-seeds DIRECTORY

Start coverage-guided fuzzing after installing Atheris with::

    PYTHONPATH=src python tools/fuzz_fleet_inputs.py
"""

from __future__ import annotations

import argparse
import atexit
import base64
import functools
import hashlib
import importlib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Final, cast

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from synapse_channel.federation_api.models import StoredEvent

from synapse_fleet.journal_codec import JournalIntegrityError, decode_journal, encode_event_batch
from synapse_fleet.licence_gate import LicenceError, verify_licence

LICENCE_FILE: Final = 0
TRUST_STORE: Final = 1
SIGNED_LICENCE: Final = 2
JOURNAL: Final = 3

NOW: Final = 1_800_000_000
"""The fixed verification time: every seed licence is valid at this instant."""

PEER: Final = "hub-b"
SIGNING_DOMAIN: Final = b"SYNAPSE-FLEET-LICENCE\x00v1\x00"
"""The licence signing domain, restated so the harness signs as an issuer would."""

KEY: Final = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"synapse-fleet fuzz licence key").digest()
)
"""A fixed key, so every run and every seed agree on the trusted signer."""


class FuzzFinding(AssertionError):
    """An input broke an invariant without raising an expected rejection."""


@dataclass(frozen=True)
class FuzzSmokeResult:
    """Summary of one deterministic seed corpus run."""

    total: int
    accepted: int
    rejected: int
    crashed: int


def _public_key() -> bytes:
    return KEY.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def _key_id() -> str:
    return f"sha256:{hashlib.sha256(_public_key()).hexdigest()}"


def _json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def trust_store(*, revoked: bool = False) -> dict[str, object]:
    """Return the trust store that names the fixed key."""
    return {
        "version": 1,
        "keys": [
            {
                "key_id": _key_id(),
                "algorithm": "ed25519",
                "public_key": base64.b64encode(_public_key()).decode("ascii"),
                "revoked": revoked,
            }
        ],
    }


def licence(**changes: object) -> dict[str, object]:
    """Return an unsigned licence valid at ``NOW``, with ``changes`` applied."""
    document: dict[str, object] = {
        "version": 1,
        "product": "synapse-channel-fleet",
        "licence_id": "lic-fuzz-001",
        "licensee_id": "licensee-fuzz",
        "tier": "team",
        "issued_at": NOW - 60,
        "not_before": NOW - 60,
        "expires_at": NOW + 3600,
        "hub_limit": 5,
        "signature": {"version": 1, "algorithm": "ed25519", "key_id": _key_id(), "value": ""},
    }
    document.update(changes)
    return document


def sign(document: dict[str, object]) -> dict[str, object] | None:
    """Sign ``document`` with the fixed key, or return None if it has no signature object."""
    envelope = document.get("signature")
    if not isinstance(envelope, dict):
        return None
    signature = {key: value for key, value in envelope.items() if key != "value"}
    try:
        signed_bytes = SIGNING_DOMAIN + _json({**document, "signature": signature})
    except (TypeError, ValueError):
        return None
    value = base64.b64encode(KEY.sign(signed_bytes)).decode("ascii")
    return {**document, "signature": {**signature, "value": value}}


def _write(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


class _Licences:
    """Two owner-only files in a private directory that every licence input reuses."""

    def __init__(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="fleet-fuzz-"))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
        self.licence = root / "licence.json"
        self.trust = root / "trust.json"

    def verify(self, licence_bytes: bytes, trust_bytes: bytes) -> bool:
        _write(self.licence, licence_bytes)
        _write(self.trust, trust_bytes)
        try:
            verify_licence(self.licence, self.trust, required_hubs=1, clock=lambda: float(NOW))
        except LicenceError:
            return False
        return True


@functools.cache
def _licences() -> _Licences:
    """Create the licence files once per process; libFuzzer calls the harness millions of times."""
    return _Licences()


def _signed_object(data: bytes) -> bytes | None:
    """Decode fuzz JSON and sign its object, or return None when there is nothing to sign."""
    try:
        decoded: object = json.loads(data, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(decoded, dict):
        return None
    signed = sign(cast("dict[str, object]", decoded))
    return None if signed is None else _json(signed)


def _no_constant(name: str) -> object:
    raise ValueError(f"non-finite JSON constant {name}")


def _journal_round_trip(data: bytes) -> bool:
    try:
        events = decode_journal(PEER, data)
    except JournalIntegrityError:
        return False
    try:
        encoded, last = encode_event_batch(PEER, events, after_seq=0)
    except JournalIntegrityError as error:
        raise FuzzFinding(f"a decoded journal does not encode again: {error}") from None
    again = decode_journal(PEER, encoded)
    if again != events or last != (events[-1].seq if events else 0):
        raise FuzzFinding("a decoded journal does not survive encoding and decoding")
    return True


def check_one_input(data: bytes) -> bool:
    """Run one input against its target; True when accepted, False when rejected."""
    if not data:
        return False
    target, body = data[0] % 4, data[1:]
    if target == LICENCE_FILE:
        return _licences().verify(body, _json(trust_store()))
    if target == TRUST_STORE:
        return _licences().verify(_json(cast("dict[str, object]", sign(licence()))), body)
    if target == SIGNED_LICENCE:
        signed = _signed_object(body)
        return signed is not None and _licences().verify(signed, _json(trust_store()))
    return _journal_round_trip(body)


def fuzz_one_input(data: bytes) -> None:
    """Atheris-compatible callback for one input."""
    check_one_input(data)


def _event(seq: int, payload: object) -> bytes:
    return _json({"seq": seq, "ts": 1000.5 + seq, "kind": "task_update", "payload": payload})


def _journal() -> bytes:
    """Return a journal written by Fleet's own encoder."""
    events = [
        StoredEvent(
            seq=seq, ts=1000.5 + seq, kind="task_update", payload={"n": seq, "t": "é\u2028"}
        )
        for seq in (1, 2, 5)
    ]
    return encode_event_batch(PEER, events, after_seq=0)[0]


def seed_inputs() -> tuple[bytes, ...]:
    """Return deterministic seeds that reach every target, valid and hostile."""
    valid = _json(cast("dict[str, object]", sign(licence())))
    journal = _journal()

    def at(target: int, body: bytes) -> bytes:
        return bytes([target]) + body

    return (
        at(LICENCE_FILE, valid),
        at(LICENCE_FILE, valid[:-7]),
        at(LICENCE_FILE, valid.replace(b'"tier":"team"', b'"tier":"team","tier":"team"')),
        at(LICENCE_FILE, b"[" * 5000 + b"]" * 5000),
        # Past the digit limit json raises ValueError; past the stack, RecursionError.
        at(LICENCE_FILE, b'{"version": ' + b"9" * 5000 + b"}"),
        at(TRUST_STORE, b"[" * 130_000 + b"]" * 130_000),
        at(LICENCE_FILE, b"\xff\xfe"),
        at(TRUST_STORE, _json(trust_store())),
        at(TRUST_STORE, _json(trust_store(revoked=True))),
        at(TRUST_STORE, _json({**trust_store(), "keys": [{"key_id": 1}]})),
        at(SIGNED_LICENCE, _json(licence())),
        # Inside the 300 s clock-skew tolerance an expired licence still verifies.
        at(SIGNED_LICENCE, _json(licence(expires_at=NOW - 1))),
        at(SIGNED_LICENCE, _json(licence(expires_at=NOW - 301))),
        at(SIGNED_LICENCE, _json(licence(hub_limit=0))),
        at(SIGNED_LICENCE, _json(licence(hub_limit=True))),
        at(SIGNED_LICENCE, _json(licence(tier="free"))),
        at(SIGNED_LICENCE, _json(licence(not_before=NOW + 3601))),
        at(SIGNED_LICENCE, _json(licence(issued_at=1.5e308))),
        at(SIGNED_LICENCE, b'{"signature": {"version": NaN}}'),
        at(SIGNED_LICENCE, b'{"no": "signature"}'),
        at(SIGNED_LICENCE, b"[1, 2]"),
        at(JOURNAL, journal),
        at(JOURNAL, journal.replace(b"\n", b"\r\n") + b"\n\n"),
        at(JOURNAL, _event(2, {}) + b"\n" + _event(1, {}) + b"\n"),
        # A raw line separator inside a string splits the line; Fleet's encoder escapes it.
        at(JOURNAL, _event(1, {"t": "a\u2028b"}) + b"\n"),
        at(JOURNAL, b'{"seq": 1, "ts": NaN, "kind": "task_update", "payload": {}}\n'),
        at(JOURNAL, _json({"seq": 1, "ts": 1.0, "kind": "nope", "payload": {}}) + b"\n"),
        at(JOURNAL, b"\xc3\x28\n"),
        at(JOURNAL, b""),
        b"",
    )


def run_seed_corpus(
    seeds: Sequence[bytes] | None = None,
    check: Callable[[bytes], bool] = check_one_input,
) -> FuzzSmokeResult:
    """Run the seeds and count accepted, rejected and crashing inputs."""
    accepted = rejected = crashed = 0
    inputs = tuple(seed_inputs() if seeds is None else seeds)
    for data in inputs:
        try:
            if check(data):
                accepted += 1
            else:
                rejected += 1
        except Exception:
            crashed += 1
    return FuzzSmokeResult(len(inputs), accepted, rejected, crashed)


def write_seeds(directory: Path) -> int:
    """Write each seed to its own file, named by its digest, and return the count."""
    directory.mkdir(parents=True, exist_ok=True)
    seeds = seed_inputs()
    for seed in seeds:
        (directory / hashlib.sha256(seed).hexdigest()).write_bytes(seed)
    return len(seeds)


def _run_atheris(argv: Sequence[str]) -> int:
    """Start coverage-guided Atheris when it is installed, otherwise explain how."""
    try:
        atheris: ModuleType = importlib.import_module("atheris")
    except ModuleNotFoundError:
        print(
            "Atheris is not installed. Run --smoke, or install Atheris to fuzz.",
            file=sys.stderr,
        )
        return 2
    instrument_all = cast(Callable[[], None], atheris.instrument_all)
    setup = cast(Callable[[list[str], Callable[[bytes], None]], None], atheris.Setup)
    fuzz = cast(Callable[[], None], atheris.Fuzz)
    # Coverage guidance: instrument the loaded decoders before libFuzzer starts.
    instrument_all()
    setup(list(argv), fuzz_one_input)
    fuzz()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the seed corpus, write it out, or start an Atheris session."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--smoke", action="store_true", help="run the deterministic seeds")
    choice.add_argument("--write-seeds", type=Path, help="write the seeds into this directory")
    arguments, passthrough = parser.parse_known_args(argv)
    if arguments.smoke:
        result = run_seed_corpus()
        print(
            f"fleet fuzz smoke: total={result.total} accepted={result.accepted} "
            f"rejected={result.rejected} crashed={result.crashed}"
        )
        return 0 if result.crashed == 0 else 1
    if arguments.write_seeds is not None:
        print(f"fleet fuzz seeds: wrote {write_seeds(arguments.write_seeds)}")
        return 0
    return _run_atheris([str(Path(__file__)), *passthrough])


if __name__ == "__main__":
    raise SystemExit(main())
