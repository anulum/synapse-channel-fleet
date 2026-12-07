# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded OpenTelemetry attribute privacy profiles
"""Define and verify the bounded Fleet OpenTelemetry privacy profiles."""

from __future__ import annotations

from enum import Enum

from synapse_channel.federation_api.evidence import (
    OtelProjection,
)


class OtelAttributeProfile(str, Enum):
    """Bounded event-span attribute profiles available to Fleet exporters.

    ``STRUCTURAL`` retains identifiers and lifecycle fields needed to assemble
    federated traces. ``DIAGNOSTIC`` additionally permits operator, path,
    free-text, and worktree fields and therefore requires an explicit opt-in.
    """

    STRUCTURAL = "structural"
    DIAGNOSTIC = "diagnostic"


OTEL_ATTRIBUTE_PROFILE_VALUES: tuple[str, ...] = tuple(
    profile.value for profile in OtelAttributeProfile
)
"""Exact command-line values accepted for the OTel attribute profile."""

SENSITIVE_SPAN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "synapse.owner",
        "synapse.paths",
        "synapse.text",
        "synapse.worktree",
    }
)
"""Span keys withheld unless the diagnostic profile is explicitly selected."""


def parse_otel_attribute_profile(value: object) -> OtelAttributeProfile:
    """Return the exact bounded profile named by ``value``.

    Parameters
    ----------
    value : object
        An existing :class:`OtelAttributeProfile` or one exact string value.

    Returns
    -------
    OtelAttributeProfile
        The validated profile.

    Raises
    ------
    ValueError
        If ``value`` is not one of the bounded profile values.
    """
    if isinstance(value, OtelAttributeProfile):
        return value
    if isinstance(value, str):
        try:
            return OtelAttributeProfile(value)
        except ValueError:
            pass
    choices = ", ".join(OTEL_ATTRIBUTE_PROFILE_VALUES)
    raise ValueError(f"OTel attribute profile must be one of: {choices}")


def validate_projection_privacy(
    projection: OtelProjection,
    profile: OtelAttributeProfile | str,
) -> None:
    """Verify that ``projection`` obeys its declared privacy profile.

    Parameters
    ----------
    projection : synapse_channel.core.causality_otel.OtelProjection
        SDK-independent projection to inspect at an export or capture boundary.
    profile : OtelAttributeProfile | str
        Declared bounded attribute profile.

    Raises
    ------
    ValueError
        If the profile is invalid or a structural projection contains a
        sensitive key.
    """
    selected = parse_otel_attribute_profile(profile)
    if selected is OtelAttributeProfile.DIAGNOSTIC:
        return
    exposed = sorted(
        {
            key
            for span in projection.spans
            for key, _value in span.attributes
            if key in SENSITIVE_SPAN_ATTRIBUTES
        }
    )
    if exposed:
        joined = ", ".join(exposed)
        raise ValueError(f"structural OTel projection contains sensitive attributes: {joined}")
