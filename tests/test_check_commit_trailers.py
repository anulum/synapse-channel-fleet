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
import yaml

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
    "seat", ["claude-0000", "codex-0000", "gemini-01", "grok-99", "kimi-aa", "grok", "Claude"]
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


@pytest.mark.parametrize(
    ("text", "label", "name"),
    [
        ("Found while gating for claude-f636.", "agent seat identifier", "claude-f636"),
        ("Routed by GROK-157251.", "agent seat identifier", "GROK-157251"),
        (
            "See HANDOVER_20261118T181923Z.",
            "coordination record name",
            "HANDOVER_20261118T181923Z",
        ),
        ("See REVIEW_2026-11-20 for the verdict.", "coordination record name", "REVIEW_2026-11-20"),
        (
            "Per LANDING_2026-11-21T1342Z.",
            "coordination record name",
            "LANDING_2026-11-21T1342Z",
        ),
        (
            "As NOTE_FROM_GROK_20261120T212421Z says.",
            "coordination record name",
            "NOTE_FROM_GROK_20261120T212421Z",
        ),
        ("Approved by RIGOR.", "internal reviewer name", "RIGOR"),
        ("Asked on hub 399765.", "hub event citation", "hub 399765"),
        ("Answered in seq #401897.", "hub event citation", "seq #401897"),
        ("Recorded as event 12345.", "hub event citation", "event 12345"),
    ],
)
def test_an_internal_identifier_in_the_body_is_rejected(text: str, label: str, name: str) -> None:
    assert TOOL.message_violations(_message(text)) == [f"{label} in the message: {name}"]


@pytest.mark.parametrize(
    "text",
    [
        "Runs on Python 3.12 and keeps PEP_8 names.",
        "Reads the snapshot_2026-11-20 fixture and the UTF_8 codec.",
        "Retries seq 4321 and event 999, below the citation width.",
        "A rigorous check, and the claude-code integration.",
        "Pins the wheel digest 9e4e4d08 of HANDOVER and REVIEW forms.",
    ],
)
def test_text_that_only_resembles_an_identifier_is_allowed(text: str) -> None:
    assert TOOL.message_violations(_message(text)) == []


def test_an_identifier_in_the_subject_is_rejected() -> None:
    message = _message().replace("a truthful subject", "land REVIEW_20261121T133713Z")

    assert TOOL.message_violations(message) == [
        "coordination record name in the message: REVIEW_20261121T133713Z"
    ]


def test_each_identifier_is_reported_once_in_first_order() -> None:
    message = _message("hub 400312, then claude-b0f9, hub 400312 again and claude-b0f9.")

    assert TOOL.message_violations(message) == [
        "agent seat identifier in the message: claude-b0f9",
        "hub event citation in the message: hub 400312",
    ]


def test_an_identifier_in_a_git_comment_line_is_ignored() -> None:
    message = _message() + "# Drafted from HANDOVER_20261118T181923Z on hub 399765\n"

    assert TOOL.message_violations(message) == []


def test_the_seat_trailer_is_judged_by_its_own_rule_only() -> None:
    # A seat-shaped suffix is refused once, as a vendor-named Seat:, not again as an identifier.
    assert TOOL.message_violations(_message(seat="Seat: claude-f636")) == [
        "vendor-named `Seat:` trailer is forbidden"
    ]


def test_a_self_applied_quality_label_in_the_subject_is_rejected() -> None:
    message = _message().replace("a truthful subject", "a comprehensive robust refactor")

    violations = TOOL.message_violations(message)
    assert any("comprehensive" in v and "robust" in v for v in violations)


def test_a_quality_label_below_the_subject_is_not_a_subject_violation() -> None:
    message = _message("The word comprehensive appears only in the body.")

    assert TOOL.message_violations(message) == []


def test_an_empty_message_reports_the_missing_trailers_and_subject() -> None:
    violations = TOOL.message_violations("")

    assert len(violations) == 3
    assert "Authored by" in violations[0]
    assert "Seat: <seat-suffix>` trailer" in violations[1]
    assert violations[2].startswith("subject is not a Conventional Commits header")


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


def _with_subject(subject: str) -> str:
    return _message().replace("chore(scope): a truthful subject", subject)


def _write(tmp_path: Path, message: str) -> Path:
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text(message, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "subject",
    [
        *(f"{kind}: change the gate" for kind in TOOL.CONVENTIONAL_TYPES),
        "feat(cli): add a command",
        "build(deps): pin the test lock",
        "fix(sync/journal): keep the slash scope",
        "build(v0.6.x): keep the dotted scope",
        "feat!: break the wire format",
        "refactor(api)!: rename a public function",
    ],
)
def test_conventional_commits_subjects_are_accepted(tmp_path: Path, subject: str) -> None:
    message = _with_subject(subject)

    assert TOOL.subject_violations(message) == []
    assert TOOL.main([str(_write(tmp_path, message))]) == 0


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("fix the gate", "not a Conventional Commits header"),
        ("fix:", "not a Conventional Commits header"),
        ("fix:  two spaces", "not a Conventional Commits header"),
        ("fix(): empty scope", "not a Conventional Commits header"),
        ("fix(API): upper-case scope", "not a Conventional Commits header"),
        ("fix(replay,forwarding): a comma in the scope", "not a Conventional Commits header"),
        ("Fix: upper-case type", "not a Conventional Commits header"),
        ("Merge branch 'feature' into main", "not a Conventional Commits header"),
        ('Revert "fix: the gate"', "not a Conventional Commits header"),
        ("deps: bump a pin", "unknown Conventional Commits type 'deps'"),
        ("transport: retry a peer", "unknown Conventional Commits type 'transport'"),
        ("fix: ends with a full stop.", "the subject description ends with a full stop"),
    ],
    ids=[
        "no-colon",
        "empty",
        "leading-space",
        "empty-scope",
        "upper-scope",
        "comma-scope",
        "upper-type",
        "merge",
        "git-revert",
        "deps-type",
        "transport-type",
        "full-stop",
    ],
)
def test_other_subjects_are_refused_by_the_hook(
    tmp_path: Path, subject: str, expected: str, capsys: pytest.CaptureFixture[str]
) -> None:
    message = _with_subject(subject)
    violations = TOOL.subject_violations(message)

    assert len(violations) == 1 and expected in violations[0]
    assert TOOL.message_violations(message) == violations
    assert TOOL.main([str(_write(tmp_path, message))]) == 1
    assert expected in capsys.readouterr().err


def test_an_unknown_type_and_a_full_stop_are_both_reported() -> None:
    assert TOOL.subject_violations(_with_subject("deps: bump a pin.")) == [
        "unknown Conventional Commits type 'deps'",
        "the subject description ends with a full stop",
    ]


def test_the_subject_is_read_after_git_comment_lines() -> None:
    message = "# Please enter the commit message.\n" + _with_subject("fix(cli): keep the hint")

    assert TOOL.message_violations(message) == []


def test_only_the_commit_msg_hook_runs_the_gate_so_published_history_stays_valid() -> None:
    """Each commit is held to the rules of the copy it was made with, never a later copy.

    The commit-msg hook runs the working copy. The one workflow that audits pushed
    commits, ``commit-trailers.yml``, runs each commit's own copy from its tree, so
    a tightened policy never re-judges published history.
    """
    config = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hooks = [hook for repo in config["repos"] for hook in repo["hooks"]]
    runs = [hook for hook in hooks if "tools/check_commit_trailers.py" in str(hook.get("entry"))]
    assert [(hook["id"], hook["stages"]) for hook in runs] == [("commit-trailers", ["commit-msg"])]

    workflows = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    assert workflows
    own_copy = 'git show "$commit:tools/check_commit_trailers.py" > "$RUNNER_TEMP/gate.py"'
    for workflow in workflows:
        text = workflow.read_text(encoding="utf-8")
        if workflow.name == "commit-trailers.yml":
            assert own_copy in text
            # The only mention of the gate is the per-commit copy from that commit's tree.
            assert text.count("tools/check_commit_trailers.py") == 1
            assert 'python "$RUNNER_TEMP/gate.py" "$RUNNER_TEMP/message"' in text
        else:
            assert "tools/check_commit_trailers.py" not in text, workflow.name

    with pytest.raises(SystemExit) as raised:
        TOOL.main([])
    assert raised.value.code == 2
