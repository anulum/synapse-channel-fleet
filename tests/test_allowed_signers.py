# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the committed signers verify real release tags
"""Check ``.github/allowed_signers`` and the release step that relies on it.

The file is checked with two published tag objects, one for each key. The release
step's own script then runs against a repository with an origin, real SSH keys and
real tags, so a tag is accepted or refused as it would be in the release build.
"""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGNERS = ROOT / ".github" / "allowed_signers"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "sbom.yml"
STEP = "The release tag is signed by a key that main lists"
SIGNATURE_START = "-----BEGIN SSH SIGNATURE-----"
# The two tag objects as `git cat-file -p` prints them.
RELEASE_KEY_TAG = """\
object 7700e2446dee3c61df266d28eb6666326491eeb1
type commit
tag v0.15.0
tagger Miroslav Šotek <protoscience@anulum.li> 1797379104 +0100

SYNAPSE Fleet 0.15.0
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg9+axb41YOMkYMWUxQCencAXtsC
/Fw+RjHFP/avYsigsAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQB4WpDc80NVXb2z9oYgn7c4xXK717Ec7VDAvhIZRHCfN4w7J8+ZdKTRjRTVclYdDQf
rD548siRSSkc5W8lpxJAE=
-----END SSH SIGNATURE-----
"""
WORKSTATION_KEY_TAG = """\
object bf0e8049e7d1870880712c6a9cd6aa39e764e60e
type commit
tag v0.15.2
tagger Miroslav Šotek <protoscience@anulum.li> 1797756184 +0100

SYNAPSE Fleet 0.15.2
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg4bME7UMq/pyAfsKCFEFfHVLhET
q0FV9jTx90LXwamvcAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQLe2/pO9BKxNDVUbbhFfmZtUnF3dOKvfVtNRRN2yeoC0tt9cUh9YPuyA8yNkX8wBhg
txRNASgWA/SR9oZq3czgw=
-----END SSH SIGNATURE-----
"""
EXPECTED = {
    "ANULUM-RELEASE": (
        'namespaces="git",valid-after="20261124000000Z",valid-before="20261217000000Z"',
        "SHA256:gk0QmU1Ivaz5buUIo2SFvZKLhhcdgt0E8aOQ+2StLBg",
    ),
    "ANULUM-WORKSTATION": (
        'namespaces="git",valid-after="20261217000000Z"',
        "SHA256:3Z8QgNRoRzoJ8J+doiSLkdO4DHPlbBpb8K5c1EdX5Hs",
    ),
}
runs_the_bash_step = pytest.mark.skipif(
    os.name == "nt", reason="the release build runs its Bash step on Linux"
)


def _verify(tag_object: str, principal: str, when: str, directory: Path) -> bool:
    """Return whether ssh-keygen accepts a tag for a principal at a UTC time."""
    payload, armour = tag_object.split(SIGNATURE_START)
    signature = directory / "tag.sig"
    signature.write_bytes((SIGNATURE_START + armour).encode("ascii"))
    command = ["ssh-keygen", "-Y", "verify", "-f", str(SIGNERS), "-I", principal]
    command += ["-n", "git", "-s", str(signature), f"-Overify-time={when}"]
    checked = subprocess.run(command, input=payload.encode("utf-8"), capture_output=True)
    return checked.returncode == 0


def test_the_file_names_exactly_the_two_keys_and_their_windows() -> None:
    found: dict[str, tuple[str, str]] = {}
    for line in SIGNERS.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        principal, options, key_type, key = line.split(" ")
        fingerprint = subprocess.run(
            ["ssh-keygen", "-lf", "-"],
            input=f"{key_type} {key}\n",
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()[1]
        assert principal not in found
        found[principal] = (options, fingerprint)
    assert found == EXPECTED


@pytest.mark.parametrize(
    ("tag_object", "principal"),
    [(RELEASE_KEY_TAG, "ANULUM-RELEASE"), (WORKSTATION_KEY_TAG, "ANULUM-WORKSTATION")],
)
def test_each_published_tag_verifies_for_its_own_signer_only(
    tag_object: str, principal: str, tmp_path: Path
) -> None:
    tagger = next(line for line in tag_object.splitlines() if line.startswith("tagger "))
    made = datetime.fromtimestamp(int(tagger.split(" ")[-2]), UTC).strftime("%Y%m%d%H%M%SZ")
    (other,) = EXPECTED.keys() - {principal}
    assert _verify(tag_object, principal, made, tmp_path)
    assert not _verify(tag_object, other, made, tmp_path)
    assert not _verify(tag_object.replace("tag v0", "tag v1"), principal, made, tmp_path)


@pytest.mark.parametrize(
    ("tag_object", "principal", "when"),
    [
        (RELEASE_KEY_TAG, "ANULUM-RELEASE", "20261123235900Z"),
        (RELEASE_KEY_TAG, "ANULUM-RELEASE", "20261217000100Z"),
        (WORKSTATION_KEY_TAG, "ANULUM-WORKSTATION", "20261216235900Z"),
    ],
)
def test_a_key_is_refused_outside_its_window(
    tag_object: str, principal: str, when: str, tmp_path: Path
) -> None:
    assert not _verify(tag_object, principal, when, tmp_path)


def _git(repo: Path, *args: str) -> None:
    """Run git in a repository without user or system configuration."""
    subprocess.run(["git", *args], cwd=repo, env=_environment(repo), check=True)


def _environment(repo: Path) -> dict[str, str]:
    """Return an environment whose git identity and configuration are the test's own."""
    return {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(repo.parent / "gitconfig"),
        "RUNNER_TEMP": str(repo.parent),
    }


@pytest.fixture
def release_repo(tmp_path: Path) -> Path:
    """Return a clone whose origin's main lists the key ``listed`` but not ``foreign``."""
    (tmp_path / "gitconfig").write_text(
        "[user]\n\tname = Release Test\n\temail = release@example.invalid\n"
        "[gpg]\n\tformat = ssh\n[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    for name in ("listed", "foreign"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(tmp_path / name)],
            check=True,
        )
    origin = tmp_path / "origin"
    (origin / ".github").mkdir(parents=True)
    public = (tmp_path / "listed.pub").read_text(encoding="ascii")
    (origin / ".github" / "allowed_signers").write_text(
        f'LISTED namespaces="git" {public}', encoding="ascii"
    )
    _git(origin, "init", "-q")
    _git(origin, "add", ".github/allowed_signers")
    _git(origin, "commit", "-q", "-m", "chore: list the signer")
    return origin


def _run_step(origin: Path, tag: str) -> int:
    """Clone the origin, replace the tag by its commit and run the release step."""
    clone = origin.parent / "clone"
    _git(origin, "clone", "-q", str(origin), str(clone))
    _git(clone, "tag", "-f", tag, f"{tag}^{{commit}}")
    steps = yaml.safe_load(RELEASE_WORKFLOW.read_text(encoding="utf-8"))["jobs"]["artifacts"][
        "steps"
    ]
    (script,) = [step["run"] for step in steps if step.get("name") == STEP]
    return subprocess.run(
        ["bash", "-e", "-c", script], cwd=clone, env={**_environment(clone), "RELEASE_TAG": tag}
    ).returncode


def _sign(origin: Path, key: str, tag: str) -> None:
    """Create a signed annotated tag at the origin with one of the test keys."""
    signing = f"user.signingkey={origin.parent / key}"
    _git(origin, "-c", signing, "tag", "-s", tag, "-m", f"Release {tag}")


@runs_the_bash_step
def test_the_release_step_accepts_a_tag_signed_by_a_listed_key(release_repo: Path) -> None:
    _sign(release_repo, "listed", "v1.0.0")
    assert _run_step(release_repo, "v1.0.0") == 0


@runs_the_bash_step
@pytest.mark.parametrize("case", ["foreign", "unsigned", "lightweight", "renamed", "own-list"])
def test_the_release_step_refuses_every_other_tag(release_repo: Path, case: str) -> None:
    if case == "foreign":
        _sign(release_repo, "foreign", "v1.0.0")
    elif case == "unsigned":
        _git(release_repo, "tag", "-a", "v1.0.0", "-m", "Release v1.0.0")
    elif case == "lightweight":
        _git(release_repo, "tag", "v1.0.0")
    elif case == "renamed":
        _sign(release_repo, "listed", "v0.9.0")
        _git(release_repo, "update-ref", "refs/tags/v1.0.0", "refs/tags/v0.9.0")
    else:
        # The tagged tree lists the foreign key, main does not.
        _git(release_repo, "checkout", "-q", "-b", "side")
        public = (release_repo.parent / "foreign.pub").read_text(encoding="ascii")
        (release_repo / ".github" / "allowed_signers").write_text(
            f'LISTED namespaces="git" {public}', encoding="ascii"
        )
        _git(release_repo, "commit", "-q", "-a", "-m", "chore: list another signer")
        _sign(release_repo, "foreign", "v1.0.0")
        _git(release_repo, "checkout", "-q", "main")
    assert _run_step(release_repo, "v1.0.0") != 0
