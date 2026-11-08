# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — commit-message trailer policy gate
"""Reject a commit message that breaks the ecosystem's trailer policy.

Commit messages are a public surface. The policy has three parts, all of which
this gate enforces before the commit is created rather than after it is pushed:
exactly one authorship line, exactly one vendor-neutral ``Seat:`` trailer
immediately preceding it, and none of the attribution trailers a vendor tool
injects by default. The last has bitten this ecosystem before — a tooling
default once put ``Co-Authored-By`` and ``Claude-Session`` on dozens of
commits, and history rewriting is the only way to remove them afterwards.
Prose naming a third-party product is *not* blocked: the provider-name
exception permits it where technically necessary.

Subject lines additionally may not carry self-applied quality labels, which the
anti-slop policy forbids in public tracked content.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REQUIRED_AUTHORSHIP_LINE = "Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)"
SEAT_PREFIX_RE = re.compile(r"^\s*Seat:")
SEAT_TRAILER_RE = re.compile(r"^Seat:\s+([A-Za-z0-9][A-Za-z0-9_-]{0,63})\s*$")
# A seat suffix may not be a vendor name or start with one followed by "-".
FORBIDDEN_SEAT_VENDORS = ("claude", "codex", "gemini", "grok", "kimi")
FORBIDDEN_SUBJECT_WORDS = (
    "elite",
    "superior",
    "etalon",
    "comprehensive",
    "robust",
    "leveraging",
    "world-class",
    "best-in-class",
)
FORBIDDEN_SUBJECT_RE = re.compile(
    r"\b(" + "|".join(re.escape(word) for word in FORBIDDEN_SUBJECT_WORDS) + r")\b",
    re.IGNORECASE,
)
# Only the trailer forms a vendor tool injects are forbidden. Prose may name a
# third-party product where that is technically necessary — a benchmark, a
# compatibility matrix, a dependency — under the coordination rules' provider-name
# exception (2026-06-02). Blocking bare vendor words would be stricter than the
# policy and would reject legitimate messages.
FORBIDDEN_TRAILER_RE = re.compile(
    r"^\s*(Co-Authored-By|Co-Authored-by|Claude-Session|Signed-Off-By-Agent"
    r"|Generated with \[?Claude|\N{ROBOT FACE} Generated with)",
    re.IGNORECASE | re.MULTILINE,
)


def _vendor_seat(seat: str) -> bool:
    """Return whether a seat suffix is a vendor name or starts with ``<vendor>-``."""
    name = seat.lower()
    return any(name == vendor or name.startswith(f"{vendor}-") for vendor in FORBIDDEN_SEAT_VENDORS)


def _significant_lines(message: str) -> list[str]:
    """Return the message lines Git keeps, dropping its comment lines.

    Parameters
    ----------
    message : str
        Raw commit message as Git presents it to the hook.

    Returns
    -------
    list of str
        Lines that survive Git's comment stripping.
    """
    return [line for line in message.splitlines() if not line.startswith("#")]


def _subject(lines: list[str]) -> str:
    """Return the first non-empty line, which Git treats as the subject.

    Parameters
    ----------
    lines : list of str
        Comment-stripped message lines.

    Returns
    -------
    str
        The subject, or an empty string for an empty message.
    """
    return next((line.strip() for line in lines if line.strip()), "")


def message_violations(message: str) -> list[str]:
    """Return every policy violation in one commit message.

    Parameters
    ----------
    message : str
        Raw commit message as Git presents it to the hook.

    Returns
    -------
    list of str
        Human-readable violations; empty when the message is compliant.
    """
    lines = _significant_lines(message)
    violations: list[str] = []

    authorship = [
        index for index, line in enumerate(lines) if line.strip() == REQUIRED_AUTHORSHIP_LINE
    ]
    if len(authorship) != 1:
        violations.append(f"expected exactly one `{REQUIRED_AUTHORSHIP_LINE}` line")

    seats = [index for index, line in enumerate(lines) if SEAT_PREFIX_RE.match(line)]
    if len(seats) != 1:
        violations.append("expected exactly one `Seat: <seat-suffix>` trailer")
    else:
        match = SEAT_TRAILER_RE.fullmatch(lines[seats[0]].strip())
        if match is None:
            violations.append("invalid vendor-neutral `Seat: <seat-suffix>` trailer")
        elif _vendor_seat(match.group(1)):
            violations.append("vendor-named `Seat:` trailer is forbidden")

    if len(authorship) == 1 and len(seats) == 1:
        between = lines[seats[0] + 1 : authorship[0]]
        if seats[0] >= authorship[0] or any(line.strip() for line in between):
            violations.append("`Seat:` must immediately precede the authorship line")

    injected = list(
        dict.fromkeys(
            match.group(1).strip() for match in FORBIDDEN_TRAILER_RE.finditer("\n".join(lines))
        )
    )
    if injected:
        violations.append(f"vendor-injected trailer is forbidden: {', '.join(injected)}")

    labels = list(
        dict.fromkeys(
            match.group(1).lower() for match in FORBIDDEN_SUBJECT_RE.finditer(_subject(lines))
        )
    )
    if labels:
        violations.append(f"forbidden subject word(s): {', '.join(labels)}")
    return violations


def main(argv: list[str] | None = None) -> int:
    """Validate the commit message file named on the command line.

    Parameters
    ----------
    argv : list of str or None, optional
        Argument vector; ``sys.argv[1:]`` when omitted.

    Returns
    -------
    int
        ``0`` when the message is compliant, ``1`` otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message_file", type=Path, help="path Git passes to commit-msg")
    arguments = parser.parse_args(argv)

    violations = message_violations(arguments.message_file.read_text(encoding="utf-8"))
    if violations:
        print(f"commit message policy: {arguments.message_file}", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by CI as a script
    raise SystemExit(main())
