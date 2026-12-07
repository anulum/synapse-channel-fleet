# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for persisted journal schema reader tables and instance values
"""Reader-table guards, newer-version projection, and journal-instance values."""

from typing import Any

import pytest
from synapse_channel.federation_api.models import (
    JournalInstance,
)

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_instance_binding import (
    MAX_JOURNAL_FLOOR,
    checked_journal_instance,
    journal_instance_from_json,
    journal_instance_to_json,
)
from synapse_fleet.journal_schema_versions import SchemaTable, readable_body

_V1 = frozenset({"version", "a"})
_V2 = frozenset({"version", "min_reader_version", "a", "b"})


def _table():
    return SchemaTable(label="thing", current=2, fields={1: _V1, 2: _V2}, min_reader={2: 2})


@pytest.mark.parametrize(
    ("fields", "min_reader", "match"),
    [
        ({1: _V1}, {2: 2}, "readable and declared"),
        ({1: _V1, 2: _V2}, {}, "readable and declared"),
        ({1: _V1, 2: _V2, 3: _V2}, {2: 2}, "newest readable"),
        ({1: _V1, 2: frozenset({"version", "a"})}, {2: 2}, "carry min_reader_version"),
    ],
)
def test_schema_table_refuses_an_inconsistent_definition(fields, min_reader, match):
    """A table must make its current version readable, newest and self-declaring."""
    with pytest.raises(ValueError, match=match):
        SchemaTable(label="thing", current=2, fields=fields, min_reader=min_reader)


def test_schema_table_names_one_or_several_readable_versions():
    """The operator message reads naturally for one version or a range."""
    assert _table().span == "versions 1-2"
    single = SchemaTable(label="thing", current=2, fields={2: _V2}, min_reader={2: 2})
    assert single.span == "version 2"


def test_known_versions_are_returned_whole_and_exact():
    """A known version is returned unchanged, and an older version without the field reads."""
    assert readable_body({"version": 1, "a": 0}, _table()) == (1, {"version": 1, "a": 0})
    body = {"version": 2, "min_reader_version": 2, "a": 0, "b": 1}
    assert readable_body(body, _table()) == (2, body)
    with pytest.raises(JournalIntegrityError, match="thing fields are invalid"):
        readable_body({"version": 1, "a": 0, "b": 1}, _table())


def test_newer_compatible_body_is_projected_onto_the_current_fields():
    """Only the current fields survive, restamped with the current version and reader."""
    body = {"version": 7, "min_reader_version": 1, "a": 0, "b": 1, "c": 2}
    assert readable_body(body, _table()) == (
        2,
        {"version": 2, "min_reader_version": 2, "a": 0, "b": 1},
    )


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ({"a": 0}, "thing fields are invalid"),
        ({"version": "2", "a": 0}, "thing version must be a positive integer"),
        ({"version": 3, "a": 0, "b": 1}, "unsupported thing version 3"),
        ({"version": 3, "min_reader_version": 3, "a": 0, "b": 1}, "needs a reader of version 3"),
        ({"version": 3, "min_reader_version": 2, "a": 0}, "thing fields are invalid"),
    ],
)
def test_unreadable_bodies_refuse_with_a_bounded_reason(body, match):
    """Missing versions, non-integers, undeclared or too-new readers and gaps refuse."""
    with pytest.raises(JournalIntegrityError, match=match):
        readable_body(body, _table())


def test_a_version_between_known_ones_is_unsupported():
    """A version below the current one that the table does not list is refused."""
    table = SchemaTable(label="thing", current=3, fields={1: _V1, 3: _V2}, min_reader={3: 3})
    with pytest.raises(JournalIntegrityError, match="unsupported thing version 2"):
        readable_body({"version": 2, "min_reader_version": 2, "a": 0, "b": 1}, table)


def test_journal_instance_values_round_trip_and_refuse_foreign_types():
    """Instances encode as exact mappings; a non-string identity is refused."""
    instance = JournalInstance(instance="0" * 32, floor=MAX_JOURNAL_FLOOR)
    assert checked_journal_instance(instance, "x") is instance
    assert checked_journal_instance(None, "x") is None
    assert journal_instance_to_json(None) is None
    assert journal_instance_from_json(None, "x") is None
    assert journal_instance_from_json(journal_instance_to_json(instance), "x") == instance
    numeric_identity: Any = 5
    with pytest.raises(JournalIntegrityError, match="x identity must be 32"):
        checked_journal_instance(JournalInstance(instance=numeric_identity, floor=0), "x")
