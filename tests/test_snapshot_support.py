# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — snapshot comparison tests
"""Hold the snapshot comparison to exact text, reviewed updates and safe names."""

from __future__ import annotations

from pathlib import Path

import pytest

from snapshot_support import SNAPSHOTS, UPDATE_VARIABLE, assert_matches_snapshot


def test_a_matching_report_passes_and_a_changed_one_shows_its_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(UPDATE_VARIABLE, raising=False)
    (tmp_path / "report.txt").write_text("fleet: ok\npeers: 2\n", encoding="utf-8")
    assert_matches_snapshot("report", "fleet: ok\npeers: 2\n", directory=tmp_path)
    with pytest.raises(pytest.fail.Exception, match=r"(?s)differs.*-peers: 2.*\+peers: 3"):
        assert_matches_snapshot("report", "fleet: ok\npeers: 3\n", directory=tmp_path)
    with pytest.raises(pytest.fail.Exception, match="differs"):
        assert_matches_snapshot("report", "fleet: ok\npeers: 2", directory=tmp_path)


def test_a_missing_snapshot_fails_unless_updating(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(UPDATE_VARIABLE, raising=False)
    with pytest.raises(
        pytest.fail.Exception, match=f"no snapshot new.txt; run with {UPDATE_VARIABLE}=1"
    ):
        assert_matches_snapshot("new", "text\n", directory=tmp_path / "snapshots")
    monkeypatch.setenv(UPDATE_VARIABLE, "1")
    assert_matches_snapshot("new", "text\r\nmore\n", directory=tmp_path / "snapshots")
    assert (tmp_path / "snapshots" / "new.txt").read_bytes() == b"text\r\nmore\n"
    monkeypatch.setenv(UPDATE_VARIABLE, "yes")
    with pytest.raises(pytest.fail.Exception, match="differs"):
        assert_matches_snapshot("new", "other\n", directory=tmp_path / "snapshots")


@pytest.mark.parametrize("name", ["", "Upper", "a/b", "../escape", "trailing-", "a--b", "a b"])
def test_a_snapshot_name_cannot_leave_the_directory(name: str) -> None:
    with pytest.raises(ValueError, match="lower-case words"):
        assert_matches_snapshot(name, "text")


def test_every_reviewed_snapshot_is_used_and_lf_terminated() -> None:
    tests = "".join(path.read_text(encoding="utf-8") for path in SNAPSHOTS.parent.glob("test_*.py"))
    for snapshot in sorted(SNAPSHOTS.glob("*")):
        assert snapshot.suffix == ".txt", snapshot.name
        assert f'"{snapshot.stem}"' in tests, f"unused snapshot {snapshot.name}"
        assert b"\r" not in snapshot.read_bytes(), snapshot.name
