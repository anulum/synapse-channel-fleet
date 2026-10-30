# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — snapshot reader for record-keeping
"""Reject bad schemas, bounds, clocks, duplicates, and broken row integrity."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from synapse_channel.core.at_rest import KEY_BYTES
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.persistence_sqlcipher import SqlCipherUnavailableError

from synapse_fleet.record_keeping import build_export
from synapse_fleet.record_keeping_source import iter_record_source


def _journal(path: Path) -> None:
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "CREATE TABLE events ("
            "seq INTEGER PRIMARY KEY, ts REAL, kind TEXT, payload TEXT, mac TEXT)"
        )


def test_reader_rows_are_the_export_input(tmp_path: Path) -> None:
    """The export is built from the snapshot reader, including a pre-1970 clock."""
    path = tmp_path / "legacy.db"
    _journal(path)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload, mac) VALUES (1, -1, 'claim', ?, NULL)",
            ('{"task_id":"legacy","score":1.5}',),
        )
    rows = list(iter_record_source(path))
    export = build_export(path)
    assert rows[0].event.payload["score"] == 1.5
    assert rows[0].event.ts == -1
    assert export.entries[0].seq == rows[0].event.seq
    assert export.entries[0].kind == "claim"
    assert export.entries[0].purpose == "operation_record"


def test_schema_bounds_clock_and_duplicates_are_rejected(tmp_path: Path) -> None:
    """A bad table, sequence, clock, kind, or repeated field refuses the snapshot."""
    missing = tmp_path / "missing-column.db"
    with closing(sqlite3.connect(missing)) as connection, connection:
        connection.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, ts REAL, kind TEXT)")
    with pytest.raises(ValueError, match="unsupported event journal schema"):
        list(iter_record_source(missing))

    bounded = tmp_path / "bounds.db"
    _journal(bounded)
    with pytest.raises(ValueError, match="through_seq"):
        list(iter_record_source(bounded, through_seq=-1))
    with pytest.raises(ValueError, match="max_events"):
        list(iter_record_source(bounded, max_events=0))

    bad_seq = tmp_path / "bad-seq.db"
    _journal(bad_seq)
    with closing(sqlite3.connect(bad_seq)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (0, 1, 'claim', '{}')"
        )
    with pytest.raises(ValueError, match="invalid event sequence"):
        list(iter_record_source(bad_seq))

    bad_clock = tmp_path / "bad-clock.db"
    _journal(bad_clock)
    with closing(sqlite3.connect(bad_clock)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1e999, 'claim', '{}')"
        )
    with pytest.raises(ValueError, match="invalid event timestamp"):
        list(iter_record_source(bad_clock))

    bad_kind = tmp_path / "bad-kind.db"
    _journal(bad_kind)
    with closing(sqlite3.connect(bad_kind)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'corrupt_event', '{}')"
        )
    with pytest.raises(ValueError, match="invalid event kind"):
        list(iter_record_source(bad_kind))

    duplicate = tmp_path / "duplicate.db"
    _journal(duplicate)
    with closing(sqlite3.connect(duplicate)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', ?)",
            ('{"task_id":"T","task_id":"other"}',),
        )
    with pytest.raises(ValueError, match="duplicate fields"):
        list(iter_record_source(duplicate))


def test_tampered_authenticated_row_fails_before_export(tmp_path: Path) -> None:
    """A changed payload under a real row key fails closed for the reader and the export."""
    path = tmp_path / "authenticated.db"
    store = EventStore(path)
    try:
        store.append("claim", {"task_id": "legacy"}, ts=1)
        key = load_or_create_row_mac_key(
            row_mac_key_path(path),
            current_max_seq=1,
            log_has_macs=False,
        )
        assert store.enable_row_mac(key) == ()
        store.append("release", {"task_id": "signed"}, ts=2)
        assert [row.authenticated for row in iter_record_source(path, row_mac=key)] == [
            False,
            True,
        ]
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("UPDATE events SET payload='{}' WHERE seq=2")
        with pytest.raises(ValueError, match="authentication failed"):
            list(iter_record_source(path, row_mac=key))
        with pytest.raises(ValueError, match="authentication failed"):
            build_export(path, row_mac_key_file=row_mac_key_path(path))
    finally:
        store.close()


def test_payload_shape_budget_and_storage_failures(tmp_path: Path) -> None:
    """Non-objects, huge values, missing files, and unreadable databases fail closed."""
    array_payload = tmp_path / "array.db"
    _journal(array_payload)
    with closing(sqlite3.connect(array_payload)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', '[]')"
        )
    with pytest.raises(ValueError, match="must be an object"):
        list(iter_record_source(array_payload))

    infinite = tmp_path / "infinite.db"
    _journal(infinite)
    with closing(sqlite3.connect(infinite)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', ?)",
            ('{"score":1e309}',),
        )
    with pytest.raises(ValueError, match="non-finite"):
        list(iter_record_source(infinite))

    constant = tmp_path / "constant.db"
    _journal(constant)
    with closing(sqlite3.connect(constant)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', ?)",
            ('{"score":Infinity}',),
        )
    with pytest.raises(ValueError, match="non-finite"):
        list(iter_record_source(constant))

    blob = tmp_path / "blob.db"
    _journal(blob)
    with closing(sqlite3.connect(blob)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', ?)",
            (b"{}",),
        )
    with pytest.raises(ValueError, match="unavailable or exceeds"):
        list(iter_record_source(blob))

    empty_payload = tmp_path / "null-payload.db"
    _journal(empty_payload)
    with closing(sqlite3.connect(empty_payload)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', NULL)"
        )
    with pytest.raises(ValueError, match="payload size"):
        list(iter_record_source(empty_payload))

    with pytest.raises(ValueError, match="existing event journal"):
        list(iter_record_source(tmp_path / "absent.db"))

    needs_key = tmp_path / "needs-key.db"
    _journal(needs_key)
    with closing(sqlite3.connect(needs_key)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload, mac) VALUES (1, 1, 'claim', '{}', 'mac')"
        )
    with pytest.raises(ValueError, match="requires its existing row key"):
        list(iter_record_source(needs_key))

    crowded = tmp_path / "crowded.db"
    store = EventStore(crowded)
    store.append("claim", {"task_id": "one"}, ts=1)
    store.append("release", {"task_id": "two"}, ts=2)
    store.close()
    with pytest.raises(ValueError, match="event budget"):
        list(iter_record_source(crowded, max_events=1))
    with pytest.raises(ValueError, match="payload byte budget"):
        list(iter_record_source(crowded, max_payload_bytes=1))

    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"this is not a database")
    with pytest.raises(ValueError, match="cannot be read"):
        list(iter_record_source(garbage))

    key_path = tmp_path / "sql.key"
    key_path.write_bytes(b"k" * KEY_BYTES)
    key_path.chmod(0o600)
    plain = tmp_path / "plain.db"
    _journal(plain)
    with pytest.raises(SqlCipherUnavailableError):
        list(iter_record_source(plain, key_file=key_path))


def test_key_file_selects_the_encrypted_driver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A key file selects the encrypted driver and still returns the stored row.

    This environment has no SQLCipher module. The test supplies the stdlib
    driver so the shipped key-application call still runs, then reads the row.
    """
    monkeypatch.setattr(
        "synapse_fleet.record_keeping_source.import_sqlcipher_module",
        lambda: sqlite3,
    )
    path = tmp_path / "driver.db"
    _journal(path)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(
            "INSERT INTO events (seq, ts, kind, payload) VALUES (1, 1, 'claim', '{}')"
        )
    key_path = tmp_path / "driver.key"
    key_path.write_bytes(b"k" * KEY_BYTES)
    key_path.chmod(0o600)
    rows = list(iter_record_source(path, key_file=key_path))
    assert rows[0].event.kind == "claim"
    assert rows[0].event.seq == 1
