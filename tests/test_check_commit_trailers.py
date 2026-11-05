# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — commit-message trailer policy tests
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]


def _load_tool(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _load_tool("check_commit_trailers")
AUTHORSHIP = TOOL.REQUIRED_AUTHORSHIP_LINE


def _message(body: str = "", *, seat: str = "Seat: 3f72", authorship: str = AUTHORSHIP) -> str:
    parts = ["chore(scope): a truthful subject", ""]
    if body:
        parts += [body, ""]
    parts += [seat, authorship]
    return "\n".join(part for part in parts if part is not None) + "\n"


def test_a_compliant_message_has_no_violations() -> None:
    assert TOOL.message_violations(_message("Explains what and why.")) == []


def test_git_comment_lines_are_ignored() -> None:
    message = _message() + "# Please enter the commit message.\n# On branch main\n"

    assert TOOL.message_violations(message) == []


def test_a_missing_authorship_line_is_rejected() -> None:
    message = "chore(scope): subject\n\nSeat: 3f72\n"

    assert any("exactly one" in v and "Authored by" in v for v in TOOL.message_violations(message))


def test_a_duplicated_authorship_line_is_rejected() -> None:
    message = _message() + AUTHORSHIP + "\n"

    assert any("Authored by" in v for v in TOOL.message_violations(message))


def test_a_missing_seat_trailer_is_rejected() -> None:
    message = f"chore(scope): subject\n\n{AUTHORSHIP}\n"

    assert any("Seat: <seat-suffix>` trailer" in v for v in TOOL.message_violations(message))


def test_two_seat_trailers_are_rejected() -> None:
    message = _message(seat="Seat: 3f72\nSeat: aeb4")

    assert any("exactly one `Seat:" in v for v in TOOL.message_violations(message))


def test_a_malformed_seat_trailer_is_rejected() -> None:
    violations = TOOL.message_violations(_message(seat="Seat: not a seat id"))

    assert any("invalid vendor-neutral" in v for v in violations)


@pytest.mark.parametrize(
    "seat", ["claude-3f72", "codex-7184", "gemini-01", "grok-99", "kimi-aa", "grok", "Claude"]
)
def test_a_vendor_named_seat_is_rejected(seat: str) -> None:
    violations = TOOL.message_violations(_message(seat=f"Seat: {seat}"))

    assert any("vendor-named" in v for v in violations)


@pytest.mark.parametrize("seat", ["157251", "cli", "grokker", "claudette"])
def test_a_neutral_seat_that_only_shares_letters_is_accepted(seat: str) -> None:
    assert TOOL.message_violations(_message(seat=f"Seat: {seat}")) == []


def test_the_seat_must_immediately_precede_the_authorship_line() -> None:
    message = f"chore(scope): subject\n\n{AUTHORSHIP}\nSeat: 3f72\n"

    assert any("immediately precede" in v for v in TOOL.message_violations(message))


def test_content_between_the_seat_and_the_authorship_line_is_rejected() -> None:
    message = f"chore(scope): subject\n\nSeat: 3f72\nan afterthought\n{AUTHORSHIP}\n"

    assert any("immediately precede" in v for v in TOOL.message_violations(message))


@pytest.mark.parametrize(
    "trailer",
    ["Co-Authored-By: someone <a@b.c>", "Claude-Session: https://example.invalid/x"],
)
def test_vendor_injected_trailers_are_rejected(trailer: str) -> None:
    message = _message() + trailer + "\n"

    assert any("vendor-injected" in v for v in TOOL.message_violations(message))


def test_prose_naming_a_third_party_product_is_allowed() -> None:
    # The provider-name exception permits this; blocking it would be stricter
    # than the policy and would reject legitimate compatibility work.
    message = _message("Admit the published OpenCode 1.18.31 host and its Gemini adapter.")

    assert TOOL.message_violations(message) == []


def test_a_self_applied_quality_label_in_the_subject_is_rejected() -> None:
    message = _message().replace("a truthful subject", "a comprehensive robust refactor")

    violations = TOOL.message_violations(message)
    assert any("comprehensive" in v and "robust" in v for v in violations)


def test_a_quality_label_below_the_subject_is_not_a_subject_violation() -> None:
    message = _message("The word comprehensive appears only in the body.")

    assert TOOL.message_violations(message) == []


def test_an_empty_message_reports_the_missing_trailers() -> None:
    violations = TOOL.message_violations("")

    assert len(violations) == 2


def test_main_accepts_a_compliant_file(tmp_path: Path) -> None:
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text(_message(), encoding="utf-8")

    assert TOOL.main([str(path)]) == 0


def test_main_rejects_and_explains(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text("chore(scope): subject\n", encoding="utf-8")

    assert TOOL.main([str(path)]) == 1

    captured = capsys.readouterr().err
    assert "commit message policy" in captured
    assert "Authored by" in captured


def test_main_defaults_to_the_process_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text(_message(), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["check_commit_trailers.py", str(path)])

    assert TOOL.main() == 0
