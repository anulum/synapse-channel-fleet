# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
"""Recovery adapters read evidence and do not repeat the mutation."""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pytest

from synapse_fleet import recovery_adapter
from synapse_fleet.cli import main
from synapse_fleet.recovery_adapter import (
    assess_deployment,
    assess_migration,
    assess_published_commit,
    render_assessment,
    run_recovery_command,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def test_deployment_marker_is_only_observed_when_present(tmp_path: Path) -> None:
    """A missing directory and a real marker give opposite continuations."""
    missing = assess_deployment(tmp_path / "absent")
    assert not missing.observed
    assert "may perform it once" in missing.continuation
    root = tmp_path / "app"
    root.mkdir()
    empty = assess_deployment(root)
    assert not empty.observed
    assert empty.evidence_source.endswith("DEPLOYED")
    (root / "DEPLOYED").write_text("ok\n")
    present = assess_deployment(root)
    assert present.observed
    assert "already happened" in render_assessment(present)
    (tmp_path / "file").write_text("nope")
    with pytest.raises(ValueError, match="deployment root"):
        assess_deployment(tmp_path / "file")
    (root / "LINK").symlink_to(root / "DEPLOYED")
    (root / "DEPLOYED").unlink()
    (root / "DEPLOYED").symlink_to(root / "LINK")
    with pytest.raises(ValueError, match="regular file"):
        assess_deployment(root)


def test_published_commit_requires_a_remote_tracking_ref(tmp_path: Path) -> None:
    """A local commit is unpublished until a remote-tracking ref contains it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "protoscience@anulum.li")
    _git(repo, "config", "user.name", "Arcane Sapience")
    (repo / "README").write_text("one\n")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "one")
    first = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    local = assess_published_commit(repo, "HEAD")
    assert not local.observed
    assert "not been observed" in local.continuation
    (repo / "README").write_text("two\n")
    _git(repo, "commit", "-am", "two")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    tip = assess_published_commit(repo, "HEAD")
    assert tip.observed
    ancestor = assess_published_commit(repo, first)
    assert ancestor.observed
    assert "refs/remotes" in ancestor.evidence_source
    missing = assess_published_commit(repo, "deadbeef")
    assert not missing.observed
    with pytest.raises(ValueError, match="revision is invalid"):
        assess_published_commit(repo, "bad rev")
    with pytest.raises(ValueError, match="cannot be read"):
        assess_published_commit(tmp_path, "HEAD")


def test_remote_listing_failure_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Git directory that cannot list remote refs does not count as published."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "protoscience@anulum.li")
    _git(repo, "config", "user.name", "Arcane Sapience")
    (repo / "README").write_text("one\n")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "one")
    real = recovery_adapter._git

    def fail_listing(path: Path, *args: str) -> subprocess.CompletedProcess[str]:
        if args and args[0] == "for-each-ref":
            return subprocess.CompletedProcess(args, 1, "", "unavailable")
        return real(path, *args)

    monkeypatch.setattr(recovery_adapter, "_git", fail_listing)
    with pytest.raises(ValueError, match="cannot be read"):
        assess_published_commit(repo, "HEAD")


def test_migration_row_is_read_without_writing(tmp_path: Path) -> None:
    """A recorded identifier is observed, and the database is not migrated."""
    database = tmp_path / "app.sqlite"
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("CREATE TABLE schema_migrations (id TEXT PRIMARY KEY)")
        connection.execute("INSERT INTO schema_migrations (id) VALUES ('001')")
    present = assess_migration(database, "001")
    absent = assess_migration(database, "002")
    assert present.observed and not absent.observed
    assert "already happened" in present.continuation
    assert "may perform it once" in absent.continuation
    bare = tmp_path / "bare.sqlite"
    sqlite3.connect(bare).close()
    assert not assess_migration(bare, "001").observed
    before = database.read_bytes()
    recorded = run_recovery_command(
        argparse.Namespace(
            recovery_kind="migration",
            database=str(database),
            migration_id="001",
            json=True,
            path="",
            repository="",
            rev="",
        )
    )
    assert recorded == 0
    assert database.read_bytes() == before
    with pytest.raises(ValueError, match="identifier is invalid"):
        assess_migration(database, "")
    with pytest.raises(ValueError, match="existing file"):
        assess_migration(tmp_path / "missing.sqlite", "001")
    garbage = tmp_path / "garbage.sqlite"
    garbage.write_bytes(b"not sqlite")
    with pytest.raises(ValueError, match="cannot be read"):
        assess_migration(garbage, "001")
    with pytest.raises(ValueError, match="identifier is invalid"):
        assess_migration(database, "bad id")
    locked = tmp_path / "locked.sqlite"
    locked.write_bytes(b"")
    locked.chmod(0)
    try:
        with pytest.raises(ValueError, match="cannot be read"):
            assess_migration(locked, "001")
    finally:
        locked.chmod(0o600)


def test_recovery_command_reports_the_deployment(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The fleet CLI returns the same read-only assessment."""
    root = tmp_path / "ship"
    root.mkdir()
    (root / "DEPLOYED").write_text("ok\n")
    code = main(["journal", "recovery", "--kind", "deployment", "--path", str(root), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["observed"] is True
    assert payload["question"] == "Does this deployment already exist?"
    missing = main(
        ["journal", "recovery", "--kind", "deployment", "--path", str(tmp_path / "nope")]
    )
    text = capsys.readouterr().out
    assert missing == 1
    assert "Observed: no" in text
    broken = main(
        [
            "journal",
            "recovery",
            "--kind",
            "commit",
            "--repository",
            str(tmp_path),
            "--rev",
            "HEAD",
        ]
    )
    assert broken == 2
    assert "cannot be read" in capsys.readouterr().out
    unknown = run_recovery_command(
        argparse.Namespace(
            recovery_kind="nope",
            json=False,
            path="",
            repository="",
            rev="",
            database="",
            migration_id="",
        )
    )
    assert unknown == 2
    assert "unknown recovery adapter" in capsys.readouterr().out
