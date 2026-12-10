# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — committed inputs for the complexity ratchet
"""Read source blobs and first-parent ranges without switching Git revisions."""

from __future__ import annotations

import shutil
import subprocess  # nosec B404
from pathlib import Path


class ComplexityError(ValueError):
    """The inputs do not permit a reliable complexity comparison."""


def read_git(root: Path, *arguments: str, data: bytes | None = None) -> bytes:
    """Run a read-only Git operation and return its complete output."""
    executable = shutil.which("git")
    if executable is None:
        raise ComplexityError("git is not on PATH")
    result = subprocess.run(  # nosec B603
        [executable, "-C", str(root), *arguments],
        input=data,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip() or f"status {result.returncode}"
        raise ComplexityError(f"git {arguments[0]} failed: {detail}")
    return result.stdout


def resolve_commit(root: Path, revision: str) -> str:
    """Resolve a user-facing revision to an exact commit identifier."""
    return (
        read_git(root, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
        .decode("ascii")
        .strip()
    )


def walk_range(
    root: Path, before: str, to: str, *, default_branch: str | None, max_commits: int
) -> tuple[str, ...]:
    """List a bounded first-parent range oldest first, or refuse it."""
    tip = resolve_commit(root, to)
    if before and set(before) == {"0"}:
        if default_branch is None:
            raise ComplexityError("an all-zero --walk-from needs --default-branch")
        default = resolve_commit(root, default_branch)
        start = read_git(root, "merge-base", tip, default).decode("ascii").strip()
    else:
        start = resolve_commit(root, before)
        try:
            read_git(root, "merge-base", "--is-ancestor", start, tip)
        except ComplexityError as error:
            raise ComplexityError(
                f"cannot anchor {before} as an ancestor of {to}: {error}"
            ) from error
    listing = read_git(
        root,
        "rev-list",
        "--reverse",
        "--first-parent",
        f"--max-count={max_commits + 1}",
        f"{start}..{tip}",
    )
    commits = tuple(listing.decode("ascii").splitlines())
    if len(commits) > max_commits:
        raise ComplexityError(
            f"the range exceeds {max_commits} commits; rerun with a larger --max-commits"
        )
    return commits or (tip,)


def parse_blob_batch(raw: bytes, objects: list[bytes]) -> list[bytes]:
    """Bind each Git batch payload to its requested object and size."""
    offset = 0
    contents: list[bytes] = []
    for expected in objects:
        boundary = raw.find(b"\n", offset)
        if boundary < 0:
            raise ComplexityError("incomplete committed blob header")
        header = raw[offset:boundary].split()
        if len(header) != 3 or header[:2] != [expected, b"blob"]:
            raise ComplexityError("committed blob identity or type differs")
        size = int(header[2])
        start = boundary + 1
        end = start + size
        if size < 0 or end >= len(raw) or raw[end : end + 1] != b"\n":
            raise ComplexityError("incomplete committed blob payload")
        contents.append(raw[start:end])
        offset = end + 1
    if offset != len(raw):
        raise ComplexityError("unexpected data after committed blobs")
    return contents


def read_sources(root: Path, revision: str, source: str) -> dict[str, bytes]:
    """Read regular Python blobs, preserving their paths and bytes exactly."""
    tree = read_git(root, "ls-tree", "-r", "-z", revision, "--", source)
    paths: list[str] = []
    objects: list[bytes] = []
    for entry in filter(None, tree.split(b"\0")):
        metadata, filename = entry.split(b"\t", 1)
        if not filename.endswith(b".py"):
            continue
        mode, kind, object_id = metadata.split()
        path = filename.decode("utf-8")
        if kind != b"blob" or mode not in {b"100644", b"100755"}:
            raise ComplexityError(f"{revision}:{path} is not a regular Python blob")
        paths.append(path)
        objects.append(object_id)
    if not objects:
        raise ComplexityError(f"{revision}: no committed Python sources under {source}")
    raw = read_git(root, "cat-file", "--batch", data=b"\n".join(objects) + b"\n")
    return dict(zip(paths, parse_blob_batch(raw, objects), strict=True))
