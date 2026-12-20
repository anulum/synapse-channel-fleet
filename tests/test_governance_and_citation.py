# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — governance files, citation metadata and the licence decision citation
"""Keep the governance set, the citation metadata and the licence decision citation truthful.

Fleet is public to read and proprietary. Its governance files carry the enterprise
header; its citation metadata names the Zenodo concept DOI and no open licence;
and ``LICENSE``, ``REUSE.toml`` and ``NOTICE`` cite one owner decision record
by the same digest, with no path into the private coordination records.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[1]
# Built from parts so that the REUSE lint does not read this line as a licence tag.
TAG = "SPDX-License-Identifier"
HEADER = f"{TAG}: LicenseRef-SYNAPSE-Enterprise"
GOVERNANCE_FILES = (
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "GOVERNANCE.md",
    "SUPPORT.md",
    ".github/CODEOWNERS",
    ".github/pull_request_template.md",
    ".github/FUNDING.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
)
DECISION = re.compile(r"Decision record: sha256:([0-9a-f]{64})")


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", GOVERNANCE_FILES)
def test_every_governance_file_exists_and_all_but_the_licence_files_carry_the_header(
    name: str,
) -> None:
    text = _text(name)
    assert text.strip(), name
    if name not in {"LICENSE", "NOTICE"}:
        assert HEADER in text.splitlines()[1] or text.startswith(f"# {HEADER}"), name


def test_the_code_owner_is_the_owning_account() -> None:
    rules = [
        line
        for line in _text(".github/CODEOWNERS").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert rules == ["* @anulum"]


def test_the_issue_chooser_sends_vulnerabilities_to_a_private_channel() -> None:
    chooser: dict[str, Any] = yaml.safe_load(_text(".github/ISSUE_TEMPLATE/config.yml"))
    assert chooser["blank_issues_enabled"] is False
    (link,) = chooser["contact_links"]
    assert link["url"].endswith("/security/advisories/new")
    assert "SECURITY.md" in link["about"]


def test_licence_reuse_and_notice_cite_the_same_decision_record() -> None:
    digests = {name: DECISION.findall(_text(name)) for name in ("LICENSE", "REUSE.toml", "NOTICE")}
    assert all(len(found) == 1 for found in digests.values()), digests
    assert len({found[0] for found in digests.values()}) == 1, digests
    for name in ("LICENSE", "REUSE.toml", "NOTICE", "CITATION.cff", ".zenodo.json"):
        assert ".coordination" not in _text(name), name


def test_the_citation_file_names_the_concept_doi_and_no_open_licence() -> None:
    citation: dict[str, Any] = yaml.safe_load(_text("CITATION.cff"))
    assert citation["cff-version"] == "1.2.0"
    assert citation["type"] == "software"
    # The concept DOI resolves to the newest release, which Zenodo archives under its
    # licence entry Other (Not Open); the README badge links the same DOI.
    assert citation["doi"] == "10.5281/zenodo.25324835"
    assert f"https://doi.org/{citation['doi']}" in _text("README.md")
    # CFF 1.2.0 takes only SPDX list identifiers in "license"; the abstract names the licence.
    assert "license" not in citation and "identifiers" not in citation
    assert "LicenseRef-SYNAPSE-Enterprise" in citation["abstract"]
    assert "not open" in citation["abstract"]
    (author,) = citation["authors"]
    assert author["orcid"] == "https://orcid.org/0009-0009-3560-0851"


def test_the_zenodo_metadata_names_the_closed_licence_entry_and_claims_no_doi() -> None:
    # Zenodo's GitHub integration ignores "closed" access and, without a licence,
    # applies CC BY 4.0, so the closed licence entry must be named.
    zenodo: dict[str, Any] = json.loads(_text(".zenodo.json"))
    assert zenodo["license"] == "other-closed"
    assert zenodo["access_right"] == "open"
    assert zenodo["upload_type"] == "software"
    for claimed in ("doi", "prereserve_doi", "related_identifiers", "communities"):
        assert claimed not in zenodo, claimed
    assert "LicenseRef-SYNAPSE-Enterprise" in zenodo["description"]
    assert "no right to use, copy, modify or distribute" in zenodo["description"]
