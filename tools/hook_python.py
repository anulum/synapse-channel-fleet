# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — interpreter resolution for hooks that need the project environment
"""Run a command under the interpreter that owns this repository's dependencies.

A ``language: system`` hook inherits whatever ``PATH`` the caller had. An
interactive shell has the project environment activated by direnv, but a one-shot
non-interactive invocation — an editor's Git client, a script, a scheduled job,
an agent runtime — does not, and a bare ``python`` there resolves to the system
interpreter with none of this project installed. That reports missing modules for
code that is present, and, worse, an ambient environment holding a *different*
build of a dependency type-checks against the wrong version and succeeds.

Hardcoding ``.venv/bin/python`` removes the ambiguity but adds three failure
modes: no operator override, no Windows layout, and no answer when the
environment lives elsewhere. Resolution order below is the one already proven in
``SYNAPSE-CHANNEL/tools/run_mypy_hook.py``.
"""

from __future__ import annotations

import os
import subprocess  # nosec B404
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_OVERRIDE_ENV = "SYNAPSE_FLEET_HOOK_PYTHON"


class PythonResolutionError(RuntimeError):
    """Raised when no executable Python interpreter can be resolved."""


def _executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def resolve_python(
    root: Path = REPO_ROOT,
    environ: Mapping[str, str] | None = None,
    *,
    fallback: str | Path | None = None,
) -> Path:
    """Resolve the interpreter that owns the repository's installed dependencies.

    Parameters
    ----------
    root : Path, optional
        Repository root searched for a virtual environment.
    environ : Mapping[str, str] or None, optional
        Environment consulted for the override; the process environment when
        omitted.
    fallback : str or Path or None, optional
        Interpreter used when the repository has no virtual environment; the
        running interpreter when omitted.

    Returns
    -------
    Path
        Absolute or root-relative path to an executable interpreter.

    Raises
    ------
    PythonResolutionError
        If the override names a non-executable path, or no candidate and no
        fallback is executable.

    Notes
    -----
    An explicit ``SYNAPSE_FLEET_HOOK_PYTHON`` is authoritative and fails closed
    rather than silently degrading to a different interpreter. The POSIX and
    Windows repository environments are preferred over the interpreter running
    this wrapper, which is typically the ambient one.
    """
    environment = os.environ if environ is None else environ
    override = environment.get(PYTHON_OVERRIDE_ENV)
    if override:
        candidate = Path(override).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        if not _executable(candidate):
            raise PythonResolutionError(
                f"{PYTHON_OVERRIDE_ENV} does not name an executable file: {candidate}"
            )
        return candidate

    for candidate in (root / ".venv" / "bin" / "python", root / ".venv" / "Scripts" / "python.exe"):
        if _executable(candidate):
            return candidate

    candidate = Path(sys.executable if fallback is None else fallback)
    if _executable(candidate):
        return candidate
    raise PythonResolutionError(f"no executable Python interpreter found; fallback was {candidate}")


def main(argv: Sequence[str] | None = None, *, root: Path = REPO_ROOT) -> int:
    """Run ``argv`` under the resolved interpreter and return its exit status.

    Parameters
    ----------
    argv : Sequence[str] or None, optional
        Arguments appended to the interpreter, such as ``["-m", "mypy"]``;
        ``sys.argv[1:]`` when omitted.
    root : Path, optional
        Repository root used for resolution and as the working directory.

    Returns
    -------
    int
        The child's exit status, or ``2`` when no interpreter could be resolved.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        print(f"usage: {Path(__file__).name} <interpreter-argument>...", file=sys.stderr)
        return 2
    try:
        python = resolve_python(root)
    except PythonResolutionError as error:
        print(str(error), file=sys.stderr)
        return 2
    # Interpreter path resolved by this module, list form, no shell.
    completed = subprocess.run(  # nosec B603
        [str(python), *arguments], cwd=root, check=False
    )
    return completed.returncode


if __name__ == "__main__":  # pragma: no cover - exercised by CI as a script
    raise SystemExit(main())
