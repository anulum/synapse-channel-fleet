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

The subject is a Conventional Commits header, ``<type>[(<scope>)][!]: <description>``.
The type is one of :data:`CONVENTIONAL_TYPES`, the same 13 types as Core's, so a
dependency change is ``build(deps): …``. The scope is one lower-case token with
no comma. The description neither starts with a space nor ends with a full stop.
A revert is ``revert: …``; Git's default ``Revert "…"`` subject is refused.

Internal coordination identifiers stay in the private coordination records: no
line of the message outside its ``Seat:`` and authorship trailers may name an
agent seat identifier, a coordination record, the internal reviewer or a hub
event. A record name is matched by its shape, a capitalised prefix of one or
more segments followed by ``_`` and a dashed date or a compact UTC stamp, so a
new record prefix needs no list update. The rule is Core's commit body policy,
version 2. It applies to commits made from the commit that introduces it on;
nothing audits older history against it.

The same holds for every rule here. This gate runs only as the ``commit-msg``
hook, from the working tree's copy of this file, so each commit is held to the
rules in force where it was made and published history is never re-checked.
Commits made before a rule was added stay valid without a history rewrite.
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
# Core's Conventional Commits grammar, unchanged, so the product line has one.
CONVENTIONAL_TYPES = (
    "bench",
    "build",
    "chore",
    "ci",
    "docs",
    "feat",
    "fix",
    "perf",
    "refactor",
    "release",
    "revert",
    "style",
    "test",
)
CONVENTIONAL_SUBJECT_RE = re.compile(
    r"^(?P<type>[a-z]+)(?:\((?P<scope>[a-z0-9][a-z0-9._/-]*)\))?!?: (?P<description>\S.*)$"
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
# Internal identifiers a message may not carry, each with the label it is reported under.
IDENTIFIER_RULES = (
    (
        "agent seat identifier",
        re.compile(r"\b(?:claude|codex|grok|gemini|kimi|qwen|llama)-[0-9a-f]{4,}\b", re.IGNORECASE),
    ),
    (
        "coordination record name",
        re.compile(
            r"(?<![A-Za-z0-9])[A-Z][A-Z0-9]*(?:_[A-Z][A-Z0-9]*)*"
            r"_(?:\d{4}-\d{2}-\d{2}(?:T\d{4,6}Z?)?|\d{8}T\d{4,6}Z?)"
        ),
    ),
    ("internal reviewer name", re.compile(r"\bRIGOR\b")),
    ("hub event citation", re.compile(r"\b(?:hub|event|seq)\s+#?\d{5,}\b", re.IGNORECASE)),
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


def _identifier_violations(lines: list[str]) -> list[str]:
    """Return one violation per kind of internal identifier the message names.

    Parameters
    ----------
    lines : list of str
        Comment-stripped message lines; the ``Seat:`` and authorship trailers
        are left out, because their own rules check them.

    Returns
    -------
    list of str
        ``"<label> in the message: <names>"`` for each rule that matches, each
        name listed once in the order it first appears.
    """
    text = "\n".join(
        line
        for line in lines
        if not SEAT_PREFIX_RE.match(line) and line.strip() != REQUIRED_AUTHORSHIP_LINE
    )
    violations: list[str] = []
    for label, pattern in IDENTIFIER_RULES:
        found = list(dict.fromkeys(match.group(0) for match in pattern.finditer(text)))
        if found:
            violations.append(f"{label} in the message: {', '.join(found)}")
    return violations


def subject_violations(message: str) -> list[str]:
    """Return why the subject is not a Conventional Commits header of an allowed type.

    Parameters
    ----------
    message : str
        Raw commit message as Git presents it to the hook.

    Returns
    -------
    list of str
        One violation for a subject that is not a header at all; otherwise one
        for an unknown type and one for a closing full stop. Empty when the
        subject is a compliant header.
    """
    subject = _subject(_significant_lines(message))
    match = CONVENTIONAL_SUBJECT_RE.fullmatch(subject)
    if match is None:
        return [
            "subject is not a Conventional Commits header "
            f"`<type>[(<scope>)][!]: <description>`: '{subject}'"
        ]
    violations: list[str] = []
    if match.group("type") not in CONVENTIONAL_TYPES:
        violations.append(f"unknown Conventional Commits type '{match.group('type')}'")
    if subject.endswith("."):
        violations.append("the subject description ends with a full stop")
    return violations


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

    violations += _identifier_violations(lines)

    labels = list(
        dict.fromkeys(
            match.group(1).lower() for match in FORBIDDEN_SUBJECT_RE.finditer(_subject(lines))
        )
    )
    if labels:
        violations.append(f"forbidden subject word(s): {', '.join(labels)}")
    return violations + subject_violations(message)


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
