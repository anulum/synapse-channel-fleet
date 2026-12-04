# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict audit-receipt file and Merkle schema validation
"""Exercise bounded receipt decoding independently of signature policy."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from synapse_fleet import journal_audit_files as audit_files
from synapse_fleet.journal_audit_files import (
    AuditCommitment,
    extract_audit_commitment,
    read_audit_receipt,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_public_view import MIRROR_VIEW

_ROOT = "ab" * 32
_RECEIPT: dict[str, object] = {
    "verification": {
        "merkle": {
            "root": _ROOT,
            "tree_size": 2,
            "first_seq": 1,
            "last_seq": 2,
            "through_seq": 2,
        }
    }
}


def test_regular_strict_json_and_valid_commitment_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(_RECEIPT), encoding="utf-8")

    receipt = read_audit_receipt(path, label="source")
    commitment = extract_audit_commitment(receipt, label="source")
    assert commitment == AuditCommitment(
        root=_ROOT,
        tree_size=2,
        first_seq=1,
        last_seq=2,
        through_seq=2,
    )

    empty = copy.deepcopy(_RECEIPT)
    verification = empty["verification"]
    assert isinstance(verification, dict)
    merkle = verification["merkle"]
    assert isinstance(merkle, dict)
    merkle.update(tree_size=0, first_seq=0, last_seq=0, through_seq=0)
    assert extract_audit_commitment(empty, label="source").tree_size == 0


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("open", "cannot read source receipt"),
        ("symlink_swap", "cannot read source receipt"),
        ("replaced", "changed before it could be read"),
        ("grew", "source receipt exceeds 1 bytes"),
        ("changed", "changed while it was being read"),
    ],
)
def test_receipt_read_refuses_file_races(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    message: str,
) -> None:
    path = tmp_path / "receipt.json"
    path.write_text("{}", encoding="utf-8")
    original_lstat = Path.lstat
    original_open = os.open
    original_fstat = os.fstat

    if case == "open":

        def refuse_open(path_value: str | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
            if Path(path_value) == path:
                raise PermissionError("refused")
            return original_open(path_value, flags, mode)

        monkeypatch.setattr(os, "open", refuse_open)
    elif case == "symlink_swap":
        moved = tmp_path / "moved.json"

        def swap_to_symlink(
            path_value: str | os.PathLike[str], flags: int, mode: int = 0o777
        ) -> int:
            if Path(path_value) == path:
                path.rename(moved)
                path.symlink_to(moved)
            return original_open(path_value, flags, mode)

        monkeypatch.setattr(os, "open", swap_to_symlink)
    elif case == "grew":
        real = path.lstat()
        monkeypatch.setattr(audit_files, "MAX_AUDIT_RECEIPT_BYTES", 1)

        def stale_lstat(self: Path) -> os.stat_result | SimpleNamespace:
            if self == path:
                return SimpleNamespace(
                    st_mode=real.st_mode,
                    st_size=1,
                    st_dev=real.st_dev,
                    st_ino=real.st_ino,
                )
            return original_lstat(self)

        monkeypatch.setattr(Path, "lstat", stale_lstat)
    else:
        calls = 0

        def changed_fstat(fd: int) -> os.stat_result | SimpleNamespace:
            nonlocal calls
            calls += 1
            current = original_fstat(fd)
            if case == "replaced" and calls == 1:
                return SimpleNamespace(
                    st_dev=current.st_dev,
                    st_ino=current.st_ino + 1,
                    st_size=current.st_size,
                    st_mtime_ns=current.st_mtime_ns,
                )
            if case == "changed" and calls == 2:
                return SimpleNamespace(
                    st_dev=current.st_dev,
                    st_ino=current.st_ino,
                    st_size=current.st_size,
                    st_mtime_ns=current.st_mtime_ns + 1,
                )
            return current

        monkeypatch.setattr(os, "fstat", changed_fstat)

    with pytest.raises(JournalIntegrityError, match=message):
        read_audit_receipt(path, label="source")


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("missing", "cannot inspect source receipt"),
        ("directory", "source receipt must be a regular file"),
        ("symlink", "source receipt must be a regular file"),
        ("oversize", "source receipt exceeds 1048576 bytes"),
        ("utf8", "source receipt is not strict JSON"),
        ("duplicate", "duplicate JSON key"),
        ("nan", "non-finite JSON constant"),
        ("array", "source receipt must be a JSON object"),
    ],
)
def test_receipt_files_are_bounded_regular_and_strict_json(
    tmp_path: Path,
    case: str,
    message: str,
) -> None:
    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps(_RECEIPT), encoding="utf-8")
    path = tmp_path / f"invalid-{case}.json"
    if case == "directory":
        path.mkdir()
    elif case == "symlink":
        path.symlink_to(valid)
    elif case == "oversize":
        path.write_bytes(b" " * 1_048_577)
    elif case == "utf8":
        path.write_bytes(b"\xff")
    elif case == "duplicate":
        path.write_text('{"verification":{},"verification":{}}', encoding="utf-8")
    elif case == "nan":
        path.write_text('{"verification":NaN}', encoding="utf-8")
    elif case == "array":
        path.write_text("[]", encoding="utf-8")
    elif case != "missing":
        raise AssertionError(case)

    with pytest.raises(JournalIntegrityError, match=message):
        read_audit_receipt(path, label="source")


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("verification", "has no verification object"),
        ("merkle", "has no Merkle commitment"),
        ("missing", "Merkle commitment is missing: last_seq"),
        ("uppercase", "root.*64 lowercase hexadecimal"),
        ("nonhex", "root.*64 lowercase hexadecimal"),
        ("boolean", "tree_size.*non-negative integer"),
        ("negative", "tree_size.*non-negative integer"),
        ("empty_bounds", "empty Merkle commitment requires zero sequence bounds"),
        ("first_zero", "non-empty Merkle commitment has invalid sequence bounds"),
        ("reversed", "non-empty Merkle commitment has invalid sequence bounds"),
        ("oversized_tree", "non-empty Merkle commitment has invalid sequence bounds"),
        ("through", "through_seq precedes its committed last_seq"),
    ],
)
def test_malformed_merkle_commitments_are_refused(
    case: str,
    message: str,
) -> None:
    altered = copy.deepcopy(_RECEIPT)
    verification = altered["verification"]
    assert isinstance(verification, dict)
    merkle = verification["merkle"]
    assert isinstance(merkle, dict)
    if case == "verification":
        altered.pop("verification")
    elif case == "merkle":
        verification.pop("merkle")
    elif case == "missing":
        merkle.pop("last_seq")
    elif case == "uppercase":
        merkle["root"] = str(merkle["root"]).upper()
    elif case == "nonhex":
        merkle["root"] = "g" * 64
    elif case == "boolean":
        merkle["tree_size"] = True
    elif case == "negative":
        merkle["tree_size"] = -1
    elif case == "empty_bounds":
        merkle.update(tree_size=0, first_seq=1, last_seq=0)
    elif case == "first_zero":
        merkle.update(tree_size=1, first_seq=0, last_seq=1)
    elif case == "reversed":
        merkle.update(tree_size=1, first_seq=2, last_seq=1)
    elif case == "oversized_tree":
        merkle.update(tree_size=3, first_seq=1, last_seq=2)
    elif case == "through":
        merkle.update(tree_size=2, first_seq=1, last_seq=2, through_seq=1)
    else:
        raise AssertionError(case)

    with pytest.raises(JournalIntegrityError, match=message):
        extract_audit_commitment(altered, label="source")


def test_commitment_view_counts_only_an_exact_int_schema_as_current() -> None:
    """A schema version of 2.0 is not version 2, so its receipt may not name a view."""
    receipt = copy.deepcopy(_RECEIPT)
    verification = receipt["verification"]
    assert isinstance(verification, dict)
    verification["merkle"] = {**verification["merkle"], "view": MIRROR_VIEW}
    receipt.update(receipt_kind=audit_files.MIRROR_RECEIPT_KIND, schema_version=2)
    assert audit_files.commitment_view(receipt, label="mirror") == MIRROR_VIEW

    receipt["schema_version"] = 2.0
    with pytest.raises(JournalIntegrityError, match="mirror receipt names a view"):
        audit_files.commitment_view(receipt, label="mirror")
