# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
"""Ask whether a mutation already happened, and do not repeat it.

Each adapter names the question, the evidence it read, and the only
continuation that evidence allows. None of them deploy, publish, or migrate.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess  # nosec B404 # read-only git queries with fixed argv, no shell
from dataclasses import dataclass
from pathlib import Path

DEPLOYMENT = "deployment"
COMMIT = "commit"
MIGRATION = "migration"
ALREADY = "Do not repeat the mutation. The evidence shows it already happened."
NOT_YET = "The mutation has not been observed. An operator may perform it once."


@dataclass(frozen=True, slots=True)
class RecoveryAssessment:
    """One read-only answer for an operator.

    Attributes
    ----------
    kind : str
        The recovery adapter that answered.
    question : str
        What was asked about the interrupted mutation.
    evidence_source : str
        Where the answer came from.
    observed : bool
        True when the mutation is already present in that evidence.
    continuation : str
        What may happen next.
    """

    kind: str
    question: str
    evidence_source: str
    observed: bool
    continuation: str


def _directory(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"{label} must be an existing directory")
    return path


def _continuation(observed: bool) -> str:
    return ALREADY if observed else NOT_YET


def assess_deployment(root: str | Path) -> RecoveryAssessment:
    """Report whether a deployment marker already exists.

    Parameters
    ----------
    root : str | Path
        Directory that would hold the deployment. A missing directory means
        the deployment has not been created. This function does not create it.

    Returns
    -------
    RecoveryAssessment
        Observed when ``DEPLOYED`` is a regular file in that directory.

    Raises
    ------
    ValueError
        The path exists and is not a directory, or the marker is a symlink.
    """
    target = Path(root)
    if not target.exists():
        return RecoveryAssessment(
            DEPLOYMENT,
            "Does this deployment already exist?",
            str(target),
            False,
            NOT_YET,
        )
    directory = _directory(target, "deployment root")
    marker = directory / "DEPLOYED"
    if marker.is_symlink():
        raise ValueError("deployment marker must be a regular file")
    observed = marker.is_file()
    return RecoveryAssessment(
        DEPLOYMENT,
        "Does this deployment already exist?",
        str(marker),
        observed,
        _continuation(observed),
    )


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # The argv is a list and never a shell. Callers pass fixed subcommands; the
    # caller revision follows --end-of-options and later calls use the resolved SHA.
    return subprocess.run(  # nosec B603 B607 # read-only git from PATH, argv list, no shell
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
    )


def _revision(rev: str) -> str:
    if not rev or any(character.isspace() or not character.isprintable() for character in rev):
        raise ValueError("commit revision is invalid")
    return rev


def assess_published_commit(repository: str | Path, rev: str) -> RecoveryAssessment:
    """Report whether a commit is already reachable from a remote-tracking ref.

    Parameters
    ----------
    repository : str | Path
        Existing Git directory. No commit, fetch, or push is performed.
    rev : str
        Commit-ish to resolve. A missing object is not a publication.

    Returns
    -------
    RecoveryAssessment
        Observed when the resolved commit is contained in ``refs/remotes``.

    Raises
    ------
    ValueError
        The path is not a directory, the revision is unsafe, or Git cannot
        read the repository.
    """
    repo = _directory(Path(repository), "commit repository")
    revision = _revision(rev)
    listed = _git(repo, "rev-parse", "--is-inside-work-tree")
    if listed.returncode != 0:
        raise ValueError("commit repository cannot be read")
    resolved = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
    if resolved.returncode != 0:
        return RecoveryAssessment(
            COMMIT,
            "Was this commit published?",
            str(repo),
            False,
            NOT_YET,
        )
    commit = resolved.stdout.strip()
    refs = _git(repo, "for-each-ref", "--format=%(objectname)", "refs/remotes")
    if refs.returncode != 0:
        raise ValueError("commit repository cannot be read")
    observed = commit in {line.strip() for line in refs.stdout.splitlines() if line.strip()}
    if not observed:
        contained = _git(repo, "branch", "--remotes", "--contains", commit)
        observed = contained.returncode == 0 and bool(contained.stdout.strip())
    return RecoveryAssessment(
        COMMIT,
        "Was this commit published?",
        f"{repo} refs/remotes",
        observed,
        _continuation(observed),
    )


def assess_migration(database: str | Path, migration_id: str) -> RecoveryAssessment:
    """Report whether a migration identifier is already recorded.

    Parameters
    ----------
    database : str | Path
        Existing SQLite file. It is opened read-only and is not migrated.
    migration_id : str
        Identifier expected in ``schema_migrations.id``.

    Returns
    -------
    RecoveryAssessment
        Observed when that identifier is present. A missing table means the
        migration has not run.

    Raises
    ------
    ValueError
        The database is missing, unreadable, or the identifier is empty.
    """
    if not migration_id or any(
        character.isspace() or not character.isprintable() for character in migration_id
    ):
        raise ValueError("migration identifier is invalid")
    target = Path(database)
    if target.is_symlink() or not target.is_file():
        raise ValueError("migration database must be an existing file")
    try:
        connection = sqlite3.connect(f"{target.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise ValueError("migration database cannot be read") from exc
    try:
        tables = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        ).fetchone()
        observed = False
        if tables is not None:
            row = connection.execute(
                "SELECT 1 FROM schema_migrations WHERE id = ?",
                (migration_id,),
            ).fetchone()
            observed = row is not None
    except sqlite3.Error as exc:
        raise ValueError("migration database cannot be read") from exc
    finally:
        connection.close()
    return RecoveryAssessment(
        MIGRATION,
        "Did this migration already run?",
        str(target),
        observed,
        _continuation(observed),
    )


def assessment_to_json(assessment: RecoveryAssessment) -> dict[str, object]:
    """Return the question, evidence, and allowed continuation."""
    return {
        "kind": assessment.kind,
        "question": assessment.question,
        "evidence_source": assessment.evidence_source,
        "observed": assessment.observed,
        "continuation": assessment.continuation,
    }


def render_assessment(assessment: RecoveryAssessment) -> str:
    """Render the operator question without a bare unknown."""
    return "\n".join(
        [
            f"Recovery check: {assessment.kind}",
            f"Question: {assessment.question}",
            f"Evidence: {assessment.evidence_source}",
            f"Observed: {'yes' if assessment.observed else 'no'}",
            f"Continuation: {assessment.continuation}",
        ]
    )


def run_recovery_command(args: argparse.Namespace) -> int:
    """Run one recovery adapter and return a process status.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed kind and the evidence path or revision for that kind.

    Returns
    -------
    int
        Zero when the mutation is already observed, one when it is not, and
        two when the arguments or evidence cannot be read.

    Raises
    ------
    ValueError
        If the recovery adapter kind is unknown.
    """
    try:
        if args.recovery_kind == DEPLOYMENT:
            assessment = assess_deployment(args.path)
        elif args.recovery_kind == COMMIT:
            assessment = assess_published_commit(args.repository, args.rev)
        elif args.recovery_kind == MIGRATION:
            assessment = assess_migration(args.database, args.migration_id)
        else:
            raise ValueError(f"unknown recovery adapter {args.recovery_kind!r}")
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    if args.json:
        print(json.dumps(assessment_to_json(assessment), sort_keys=True))
    else:
        print(render_assessment(assessment))
    return 0 if assessment.observed else 1
