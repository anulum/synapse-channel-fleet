# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owner-directory interoperability with Core persistence
"""Exercise real Core file birth and authenticated replay beneath Fleet directories."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.secure_path import assert_owner_only_file_path

from synapse_fleet.journal_atomic import ensure_owner_directory


@pytest.mark.parametrize("nested", [False, True])
def test_public_directory_protects_mode600_file_before_first_write(
    tmp_path: Path, nested: bool
) -> None:
    """An ordinary mode600 creator obtains the owner-only floor before writing."""
    root = tmp_path / "ordinary-child-birth"
    if nested:
        root = root / "child" / "grandchild"
    ensure_owner_directory(root, label="ordinary child birth")
    target = root / "ordinary.key"
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        assert target.stat().st_size == 0
        assert_owner_only_file_path(target, purpose="ordinary child birth")
        assert os.write(descriptor, b"owned child") == len(b"owned child")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    assert target.read_bytes() == b"owned child"
    assert_owner_only_file_path(target, purpose="ordinary child persisted")


@pytest.mark.parametrize("nested", [False, True])
def test_public_directory_supports_core_authenticated_database_reopen(
    tmp_path: Path, nested: bool
) -> None:
    """Core-created keys and SQLite sidecars remain private through cold replay."""
    root = tmp_path / "core-replay"
    if nested:
        root = root / "child" / "grandchild"
    ensure_owner_directory(root, label="Core journal root")
    database = root / "events.db"
    key_path = row_mac_key_path(database)
    store = EventStore(database)
    key = load_or_create_row_mac_key(key_path, current_max_seq=0, log_has_macs=False)
    try:
        assert store.enable_row_mac(key) == ()
        assert store.append("chat", {"body": "first"}, ts=1, durable=True) == 1
        assert store.append("chat", {"body": "second"}, ts=2, durable=True) == 2
        events = store.read_all()
        for path in (
            key_path,
            database,
            Path(str(database) + "-wal"),
            Path(str(database) + "-shm"),
        ):
            assert path.is_file()
            assert_owner_only_file_path(path, purpose="Core journal custody")
    finally:
        store.close()
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in (key_path, database)}
    restored = load_or_create_row_mac_key(key_path, current_max_seq=2, log_has_macs=True)
    assert restored == key
    reopened = EventStore(database)
    try:
        assert reopened.enable_row_mac(restored) == ()
        assert reopened.read_all() == events
        for path in (
            key_path,
            database,
            Path(str(database) + "-wal"),
            Path(str(database) + "-shm"),
        ):
            assert_owner_only_file_path(path, purpose="Core journal reopened custody")
    finally:
        reopened.close()
    assert {
        path: hashlib.sha256(path.read_bytes()).hexdigest() for path in (key_path, database)
    } == before
