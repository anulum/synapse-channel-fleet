# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the development container matches what CI runs
"""Keep ``.devcontainer/devcontainer.json`` reproducible and in step with CI.

The image is pinned by digest, and so is any feature. It stands in a Dockerfile
that Dependabot reads: a digest in the configuration itself stood still for 17
months. Its Python minor is the one the single-Python jobs use, with a separate
minor for independent package builds. The system packages are the ones the CI
test job installs. Python dependencies come from the hash-locked CI test profile,
never from an open resolve.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
PINNED = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")


def _container() -> dict[str, Any]:
    config: dict[str, Any] = json.loads(
        (ROOT / ".devcontainer" / "devcontainer.json").read_text(encoding="utf-8")
    )
    return config


def _jobs() -> list[tuple[str, str, dict[str, Any]]]:
    jobs: list[tuple[str, str, dict[str, Any]]] = []
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        jobs.extend((workflow.name, name, job) for name, job in document["jobs"].items())
    return jobs


def _single_python_minors() -> set[str]:
    """Return the ordinary single-Python versions and verify the rebuild exception."""
    minors: set[str] = set()
    for workflow, name, job in _jobs():
        versions = [
            str(step.get("with", {}).get("python-version"))
            for step in job.get("steps", [])
            if str(step.get("uses", "")).startswith("actions/setup-python@")
        ]
        if (workflow, name) == ("sbom.yml", "reproduce"):
            assert versions == ["3.13"]
        elif len(versions) == 1 and re.fullmatch(r"\d+\.\d+", versions[0]):
            minors.add(versions[0])
    return minors


def _apt_packages(command: str) -> set[str]:
    """Return the package names of every ``apt-get install`` in ``command``."""
    packages: set[str] = set()
    for match in re.finditer(r"apt-get install ([^&\n]+)", command):
        packages.update(word for word in match.group(1).split() if not word.startswith("-"))
    return packages


def _image() -> str:
    """Return the one base image that the container's Dockerfile names."""
    assert _container()["build"] == {"dockerfile": "Dockerfile"}
    recipe = (ROOT / ".devcontainer" / "Dockerfile").read_text(encoding="utf-8")
    (image,) = re.findall(r"^FROM (\S+)$", recipe, re.MULTILINE)
    return str(image)


def test_the_image_and_any_feature_are_pinned_by_digest() -> None:
    config = _container()
    assert "image" not in config
    assert PINNED.fullmatch(_image())
    for feature in config.get("features", {}):
        assert PINNED.fullmatch(feature), feature


def test_python_is_the_minor_every_single_python_job_sets_up() -> None:
    image_python = re.search(r"/python:\d+\.\d+\.\d+-(\d+\.\d+)-", _image())
    assert image_python is not None
    assert _single_python_minors() == {image_python.group(1)}


def test_dependabot_reads_the_folder_of_every_dockerfile() -> None:
    """An image outside these folders gets no update and no word about it."""
    config = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    (docker,) = [one for one in config["updates"] if one["package-ecosystem"] == "docker"]
    tracked = subprocess.run(
        ["git", "ls-files", "--", "Dockerfile", "**/Dockerfile"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    folders = {f"/{Path(name).parent}" for name in tracked.stdout.split()}
    assert set(docker["directories"]) == folders


def test_the_system_packages_are_the_ones_the_ci_tests_install() -> None:
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    installed = {
        package
        for step in ci["jobs"]["tests"]["steps"]
        for package in _apt_packages(str(step.get("run", "")))
    }
    assert installed
    assert _apt_packages(_container()["postCreateCommand"]) == installed


def test_dependencies_come_from_the_hash_locked_test_profile() -> None:
    command = _container()["postCreateCommand"]
    assert (
        "python -m pip install --require-hashes -r .github/requirements/requirements-test.txt"
        in command
    )
    assert "python -m pip install --no-deps -e ." in command
    assert command.count("pip install") == 2


def test_the_installed_commands_are_on_the_path() -> None:
    """``pip install`` as the image's user puts ``synapse-fleet`` in ``~/.local/bin``."""
    assert _container()["remoteEnv"] == {"PATH": "/home/vscode/.local/bin:${containerEnv:PATH}"}
