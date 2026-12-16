# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — stateful property test of licence issue, trust and time
"""Drive an issuer and an operator through licence life events in any order.

Hypothesis chooses the sequence: issue a licence with any key, trust a new key,
revoke one, let time pass or set the clock near the skew edges, resize the
fleet, or tamper with the signed file.
After every step the real files on disk are verified, and the decision must
equal an independent model of the licence rules: the signer is trusted and not
revoked, the document is untouched, the clock is inside the validity window
with 300 s of skew, and the licence covers the fleet. An accepted licence must
also report exactly the scope that was issued.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import HealthCheck, event, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from licence_test_support import key_id_for, licence_document, public_key_bytes, write_json
from synapse_fleet.licence_gate import (
    LICENCE_CLOCK_SKEW_SECONDS,
    LicenceError,
    VerifiedLicence,
    verify_licence,
)

START = 2_000_000_000
SKEW = int(LICENCE_CLOCK_SKEW_SECONDS)
_near_an_edge = st.sampled_from([-SKEW - 1, -SKEW, -SKEW + 1, SKEW - 1, SKEW, SKEW + 1]) | (
    st.integers(-SKEW - 2, SKEW + 2)
)
"""Clock offsets from an issue or expiry time, with the exact skew edges drawn often."""


def _key(number: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"key %d" % number).digest())


@dataclass(frozen=True)
class _Issued:
    """What the issuer signed, and with which key."""

    key: int
    tier: str
    hub_limit: int
    issued_at: int
    expires_at: int | None


class LicenceLifecycle(RuleBasedStateMachine):
    """The verified decision always equals the model of the licence rules."""

    def __init__(self) -> None:
        super().__init__()
        self._directory = TemporaryDirectory()
        root = Path(self._directory.name)
        self.licence_path = root / "licence.json"
        self.trust_path = root / "trust.json"
        self.now = START
        self.required_hubs = 1
        self.trusted: dict[int, bool] = {0: False}
        self.issued = _Issued(0, "team", 5, START - 60, START + 3600)
        self.tampered = False
        self._write_trust()
        self._write_licence()

    def teardown(self) -> None:
        self._directory.cleanup()

    def _write_trust(self) -> None:
        keys = [
            {
                "key_id": key_id_for(_key(number)),
                "algorithm": "ed25519",
                "public_key": base64.b64encode(public_key_bytes(_key(number))).decode("ascii"),
                "revoked": revoked,
            }
            for number, revoked in sorted(self.trusted.items())
        ]
        write_json(self.trust_path, {"version": 1, "keys": keys}, 0o644)

    def _write_licence(self) -> None:
        issued = self.issued
        document = licence_document(
            _key(issued.key),
            now=issued.issued_at,
            tier=issued.tier,
            hub_limit=issued.hub_limit,
            expires_at=issued.expires_at,
        )
        write_json(self.licence_path, document, 0o600)
        self.tampered = False

    @rule(
        key=st.integers(0, 3),
        tier=st.sampled_from(["team", "enterprise"]),
        hub_limit=st.integers(1, 6),
        age=st.integers(-2 * SKEW, 10_000),
        lifetime=st.none() | st.integers(1, 20_000),
    )
    def issue(self, key: int, tier: str, hub_limit: int, age: int, lifetime: int | None) -> None:
        issued_at = self.now - age
        expires_at = None if lifetime is None else issued_at + lifetime
        self.issued = _Issued(key, tier, hub_limit, issued_at, expires_at)
        self._write_licence()

    @rule(key=st.integers(0, 3))
    def trust(self, key: int) -> None:
        self.trusted.setdefault(key, False)
        self._write_trust()

    @precondition(lambda machine: bool(machine.trusted))
    @rule(data=st.data())
    def revoke(self, data: st.DataObject) -> None:
        key = data.draw(st.sampled_from(sorted(self.trusted)))
        self.trusted[key] = True
        self._write_trust()

    @rule(seconds=st.integers(1, 30_000))
    def wait(self, seconds: int) -> None:
        self.now += seconds

    @rule(delta=_near_an_edge)
    def set_the_clock_near_the_issue_time(self, delta: int) -> None:
        """Operator clocks drift both ways; the skew edges are where off-by-ones hide."""
        self.now = self.issued.issued_at + delta

    @precondition(lambda machine: machine.issued.expires_at is not None)
    @rule(delta=_near_an_edge)
    def set_the_clock_near_the_expiry(self, delta: int) -> None:
        expires_at = self.issued.expires_at
        assert expires_at is not None
        self.now = expires_at + delta

    @rule(hubs=st.integers(1, 6))
    def resize(self, hubs: int) -> None:
        self.required_hubs = hubs

    @rule(hub_limit=st.integers(1, 100))
    def tamper(self, hub_limit: int) -> None:
        """Rewrite the signed hub limit; writing the signed value back restores the original."""
        document = json.loads(self.licence_path.read_text(encoding="utf-8"))
        document["hub_limit"] = hub_limit
        write_json(self.licence_path, document, 0o600)
        self.tampered = hub_limit != self.issued.hub_limit

    def _expected(self) -> bool:
        issued = self.issued
        signer_trusted = issued.key in self.trusted and not self.trusted[issued.key]
        started = issued.issued_at <= self.now + SKEW
        unexpired = issued.expires_at is None or issued.expires_at >= self.now - SKEW
        covers = issued.hub_limit >= self.required_hubs
        return signer_trusted and not self.tampered and started and unexpired and covers

    @invariant()
    def the_decision_equals_the_model(self) -> None:
        try:
            verified: VerifiedLicence | None = verify_licence(
                self.licence_path,
                self.trust_path,
                required_hubs=self.required_hubs,
                clock=lambda: float(self.now),
            )
        except LicenceError:
            verified = None
        assert (verified is not None) is self._expected()
        event("accepted" if verified is not None else "refused")
        if verified is not None:
            issued = self.issued
            assert (verified.tier, verified.hub_limit) == (issued.tier, issued.hub_limit)
            assert (verified.issued_at, verified.expires_at) == (
                issued.issued_at,
                issued.expires_at,
            )
            assert verified.key_id == key_id_for(_key(issued.key))


def test_licence_lifecycle() -> None:
    # A plain function, not the generated unittest TestCase: its JUnit record names this
    # module, which the CI shard seal requires, rather than hypothesis/stateful.py.
    run_state_machine_as_test(
        LicenceLifecycle,
        settings=settings(
            max_examples=150,
            stateful_step_count=25,
            database=None,
            deadline=None,
            suppress_health_check=[HealthCheck.too_slow],
        ),
    )
