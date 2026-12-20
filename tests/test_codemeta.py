# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the CodeMeta record says what the citation and the package say
"""Keep ``codemeta.json`` a CodeMeta 2.0 record that agrees with its sources.

``CITATION.cff`` is the source for the author, the repository, the URL and the
keywords; ``pyproject.toml`` for the version, the description and the supported
Python. Fleet is proprietary, so the record names no licence; its identifier is the
Zenodo concept DOI the citation file names. A field that drifts from its source
fails here.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _codemeta() -> dict[str, Any]:
    record: dict[str, Any] = json.loads((ROOT / "codemeta.json").read_text(encoding="utf-8"))
    return record


def _citation() -> dict[str, Any]:
    citation: dict[str, Any] = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    return citation


def _project() -> dict[str, Any]:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project: dict[str, Any] = data["project"]
    return project


def test_the_record_is_a_codemeta_2_software_record_of_python_code() -> None:
    record = _codemeta()
    assert record["@context"] == "https://doi.org/10.5063/schema/codemeta-2.0"
    assert record["@type"] == "SoftwareSourceCode"
    assert record["name"] == "SYNAPSE CHANNEL FLEET"
    assert _citation()["title"].startswith(record["name"] + ":")
    assert record["programmingLanguage"] == ["Python"]


def test_the_record_claims_no_licence_and_names_the_citation_doi() -> None:
    record = _codemeta()
    for claimed in ("license", "sameAs", "readme", "downloadUrl"):
        assert claimed not in record, claimed
    assert record["identifier"] == "https://doi.org/" + _citation()["doi"]


def test_the_record_agrees_with_the_citation() -> None:
    record = _codemeta()
    citation = _citation()
    assert record["codeRepository"] == citation["repository-code"]
    assert record["url"] == citation["url"]
    assert record["keywords"] == citation["keywords"]
    (author,) = record["author"]
    (cited,) = citation["authors"]
    assert author["@id"] == cited["orcid"]
    assert (author["givenName"], author["familyName"]) == (
        cited["given-names"],
        cited["family-names"],
    )
    assert author["affiliation"]["name"] == cited["affiliation"]


def test_the_record_agrees_with_the_package() -> None:
    record = _codemeta()
    project = _project()
    assert record["version"] == project["version"]
    assert record["description"] == project["description"]
    assert record["softwareRequirements"] == ["Python " + project["requires-python"]]
