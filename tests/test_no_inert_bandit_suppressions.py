# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — guard against inert Bandit suppression comments in tests
"""Refuse Bandit suppression comments under tests/, where Bandit never runs."""

from __future__ import annotations

import io
import re
import tokenize
from pathlib import Path

_TESTS_ROOT = Path(__file__).resolve().parent
_MARKER = "no" + "sec"
_MARKER_RE = re.compile(rf"\b{_MARKER}\b", re.IGNORECASE)


def find_test_suppression_comments(root: Path) -> list[tuple[str, int, str]]:
    """Return ``(relpath, lineno, line)`` for every matching comment under ``root``."""
    offenders: list[tuple[str, int, str]] = []
    for path in sorted(root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        lines = source.splitlines()
        rel = path.relative_to(root.parent).as_posix()
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type != tokenize.COMMENT:
                continue
            if _MARKER_RE.search(token.string):
                lineno = token.start[0]
                line_text = lines[lineno - 1]
                offenders.append((rel, lineno, line_text))
    return offenders


def format_offender_report(offenders: list[tuple[str, int, str]]) -> str:
    """Format a failure message naming the exact count and every offending line."""
    header = (
        f"Found {len(offenders)} inert '# {_MARKER}' comment(s) under tests/ "
        "(Bandit scans src/ and tools/ only):"
    )
    details = "\n".join(f"  {rel}:{lineno}: {text}" for rel, lineno, text in offenders)
    return f"{header}\n{details}"


def test_no_inert_suppression_comments_under_tests() -> None:
    """Fail if any Python file under tests/ carries a Bandit suppression comment."""
    offenders = find_test_suppression_comments(_TESTS_ROOT)
    assert not offenders, format_offender_report(offenders)


def test_scanner_reports_count_and_lines_and_ignores_string_literals(tmp_path: Path) -> None:
    """Verify the guard catches comment markers with count and lines while ignoring strings."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    bad_file = tests_dir / "test_sample.py"
    marker_comment = "#" + " " + _MARKER
    bad_file.write_text(
        f'LITERAL = "{marker_comment} B101"\n'
        f"import subprocess  {marker_comment} B404\n"
        f"x = 1  # {_MARKER.upper()} B603 -- reason\n",
        encoding="utf-8",
    )

    offenders = find_test_suppression_comments(tests_dir)
    assert len(offenders) == 2
    assert offenders[0][0] == "tests/test_sample.py"
    assert offenders[0][1] == 2
    assert offenders[1][1] == 3

    report = format_offender_report(offenders)
    assert f"Found 2 inert '# {_MARKER}' comment(s)" in report
    assert "tests/test_sample.py:2:" in report
    assert "tests/test_sample.py:3:" in report
    assert "LITERAL" not in report
