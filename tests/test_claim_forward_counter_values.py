# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public counter value normalization and native integer bounds
"""Keep caller-defined integer methods out of validation and durable accumulation."""

from __future__ import annotations

from enum import IntEnum
from pathlib import Path
from typing import cast

import pytest

from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_COUNTER,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)

_ZERO = dict.fromkeys(("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0)


class _CallerCounter(int):
    """Represent a real numeric caller object whose hooks misreport its value and sum."""

    def __lt__(self, other: int) -> bool:
        """Misreport negative-range comparisons from this supplied object."""
        return False

    def __gt__(self, other: int) -> bool:
        """Misreport overflow comparisons from this supplied object."""
        return False

    def __int__(self) -> int:
        """Misreport conversion while retaining the actual underlying integer."""
        return 0

    def __radd__(self, other: int) -> int:
        """Replace a sum if a caller-defined method participates in accumulation."""
        return self


class _EnumCounter(IntEnum):
    """Represent an ordinary integer enum accepted as an interoperable counter."""

    FIVE = 5


class _CallerClock(float):
    """Supply a real float whose conversion hides non-finite or different values."""

    def __float__(self) -> float:
        """Misreport conversion independently of the underlying floating-point value."""
        return 0.0


class _CallerProxy:
    """Report a numeric class without holding a real native numeric value."""

    def __getattribute__(self, name: str) -> object:
        """Expose the supplied proxy class through normal Python attribute lookup."""
        if name == "__class__":
            return int
        return cast(object, object.__getattribute__(self, name))


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("value", [-1, MAX_FORWARD_COUNTER + 1])
def test_invalid_integer_subclass_is_refused_before_state_changes(
    tmp_path: Path, existing: bool, value: int
) -> None:
    """Actual underlying integer bounds apply before creating or changing state.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for state prepared through the public API when requested.
    existing : bool
        Preserve an existing counter generation or prove no state is created.
    value : int
        Negative or over-maximum integer hidden by a caller's Python methods.
    """
    state = tmp_path / "counter-value-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}) if existing else None
    status = state / FORWARD_STATUS_NAME
    original = status.read_bytes() if existing else None
    metadata = status.stat() if existing else None
    supplied = _CallerCounter(value)
    assert int.__int__(supplied) == value and int(supplied) == 0
    with pytest.raises(ForwardStatusError, match="counter delta.forwarded.*no greater than"):
        record_forward_metrics(state, {**_ZERO, "forwarded": supplied})
    if existing:
        assert status.read_bytes() == original and status.stat() == metadata
        assert read_forward_status(state) == expected
        assert (
            record_forward_metrics(state, {**_ZERO, "forwarded": 1})["counters"]["forwarded"] == 4
        )
    else:
        assert not state.exists() and read_forward_status(state) is None


@pytest.mark.parametrize("value", [0, 5, MAX_FORWARD_COUNTER])
def test_valid_integer_subclass_round_trips_its_underlying_value(
    tmp_path: Path, value: int
) -> None:
    """Persist native integers instead of caller conversion or arithmetic results.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent of an owner-protected state created through the public writer.
    value : int
        Valid zero, ordinary integer or maximum interoperable counter.
    """
    state = tmp_path / "counter-value-custody"
    supplied = _CallerCounter(value)
    first = record_forward_metrics(state, {**_ZERO, "forwarded": supplied}, clock=lambda: 1.0)
    assert first["counters"]["forwarded"] == value
    assert all(type(v) is int for v in first["counters"].values())
    assert read_forward_status(state) == first
    assert record_forward_metrics(state, _ZERO, clock=lambda: 2.0)["counters"]["forwarded"] == value


@pytest.mark.parametrize("supplied", [_CallerCounter(5), _EnumCounter.FIVE])
def test_integer_subclass_accumulates_without_replacing_prior_counters(
    tmp_path: Path, supplied: int
) -> None:
    """Accepted integer subclasses retain the ordinary mathematical sum.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for an existing cumulative generation of three.
    supplied : int
        Caller-defined comparison/arithmetic hooks or an ordinary integer enum.
    """
    state = tmp_path / "counter-value-custody"
    record_forward_metrics(state, {**_ZERO, "forwarded": 3}, clock=lambda: 1.0)
    updated = record_forward_metrics(state, {**_ZERO, "forwarded": supplied}, clock=lambda: 2.0)
    assert updated["counters"]["forwarded"] == 8
    assert type(updated["counters"]["forwarded"]) is int
    assert read_forward_status(state) == updated


@pytest.mark.parametrize("field", ["counter", "clock"])
@pytest.mark.parametrize("existing", [False, True])
def test_numeric_class_proxy_is_refused_within_public_error_boundary(
    tmp_path: Path, field: str, existing: bool
) -> None:
    """Numeric proxies cannot escape validation with primitive conversion errors.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for absent or existing protected counter state.
    field : str
        Counter delta or clock source receiving the caller's proxy.
    existing : bool
        Preserve an existing generation or refuse before creating state.
    """
    state = tmp_path / "counter-value-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}) if existing else None
    supplied = _CallerProxy()
    assert isinstance(supplied, int) and not issubclass(type(supplied), int)
    with pytest.raises(ForwardStatusError):
        if field == "counter":
            record_forward_metrics(state, {**_ZERO, "forwarded": supplied})
        else:
            record_forward_metrics(state, _ZERO, clock=lambda: cast(float, supplied))
    assert read_forward_status(state) == expected
    if not existing:
        assert not state.exists()


@pytest.mark.parametrize("reading", [float("nan"), float("inf"), float("-inf")])
@pytest.mark.parametrize("existing", [False, True])
def test_nonfinite_clock_subclass_is_refused_before_state_changes(
    tmp_path: Path, reading: float, existing: bool
) -> None:
    """Actual clock finiteness is validated independently of caller conversions.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for an absent or existing owned generation.
    reading : float
        Non-finite timestamp hidden by a real float subclass conversion method.
    existing : bool
        Preserve the saved counter generation or prove no state creation.
    """
    state = tmp_path / "counter-value-custody"
    expected = record_forward_metrics(state, {**_ZERO, "forwarded": 3}) if existing else None
    supplied = _CallerClock(reading)
    assert float(supplied) == 0.0
    with pytest.raises(ForwardStatusError, match="clock must be finite"):
        record_forward_metrics(state, _ZERO, clock=lambda: supplied)
    assert read_forward_status(state) == expected
    if not existing:
        assert not state.exists()


@pytest.mark.parametrize("supplied", [_CallerClock(1.5), _CallerCounter(5), _EnumCounter.FIVE])
def test_valid_clock_subclass_persists_its_underlying_timestamp(
    tmp_path: Path, supplied: object
) -> None:
    """Finite genuine numeric subclasses preserve their native timestamp value.

    Parameters
    ----------
    tmp_path : Path
        Fresh parent for protected state created through the public writer.
    supplied : object
        Genuine float or integer subclass with an actual finite numeric value.
    """
    state = tmp_path / "counter-value-custody"
    expected = 1.5 if type(supplied) is _CallerClock else 5.0
    document = record_forward_metrics(state, _ZERO, clock=lambda: cast(float, supplied))
    assert document["written_at"] == expected and type(document["written_at"]) is float
    assert read_forward_status(state) == document
