# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded OTel privacy-profile contracts
"""Exercise profile parsing and projection-boundary privacy enforcement."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from otel_test_support import sample_batch, sample_snapshot
from synapse_fleet.otel_privacy import (
    SENSITIVE_SPAN_ATTRIBUTES,
    OtelAttributeProfile,
    parse_otel_attribute_profile,
    validate_projection_privacy,
)


@pytest.mark.parametrize("profile", tuple(OtelAttributeProfile))
def test_profile_parser_accepts_only_bounded_enum_and_string_values(
    profile: OtelAttributeProfile,
) -> None:
    """Resolve each supported enum or CLI value without widening the set."""
    assert parse_otel_attribute_profile(profile) is profile
    assert parse_otel_attribute_profile(profile.value) is profile


@pytest.mark.parametrize("value", ("", "full", "STRUCTURAL", True, None))
def test_profile_parser_refuses_unknown_or_non_string_values(value: object) -> None:
    """Reject aliases and coercions that could silently enable sensitive data."""
    with pytest.raises(ValueError, match="must be one of: structural, diagnostic"):
        parse_otel_attribute_profile(value)


def test_structural_boundary_rejects_sensitive_projection_keys(tmp_path: Path) -> None:
    """Catch a sensitive key introduced after the pure projection was built."""
    batch = sample_batch(sample_snapshot(tmp_path / "state"))
    validate_projection_privacy(batch.projection, OtelAttributeProfile.STRUCTURAL)

    event_index = next(
        index for index, span in enumerate(batch.projection.spans) if span.parent_span_id_hex
    )
    event = batch.projection.spans[event_index]
    mutated_event = replace(
        event,
        attributes=(*event.attributes, ("synapse.owner", "seat-a")),
    )
    spans = list(batch.projection.spans)
    spans[event_index] = mutated_event
    mutated_projection = replace(batch.projection, spans=tuple(spans))

    with pytest.raises(ValueError, match="synapse.owner"):
        validate_projection_privacy(mutated_projection, OtelAttributeProfile.STRUCTURAL)
    validate_projection_privacy(mutated_projection, OtelAttributeProfile.DIAGNOSTIC)
    assert "synapse.owner" in SENSITIVE_SPAN_ATTRIBUTES
