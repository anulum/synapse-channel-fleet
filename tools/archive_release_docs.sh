#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build the documentation of one release for the gh-pages branch
#
# usage: archive_release_docs.sh <release tag> <output folder>
#
# Run at the root of a clone that has the tag and a local gh-pages branch, with mike on
# PATH. The documentation is built from the tag, never from the current tree. The output
# folder receives bundle/, which tools/docs_release_archive.py apply-bundle reads, and
# pages/, the new release under its published path, for the accessibility audit. A
# release that the branch already holds writes neither.
set -euo pipefail

tag=${1:?expected a release tag}
output=${2:?expected an output folder}
archive=(python tools/docs_release_archive.py)

before=$(git rev-parse --verify "refs/heads/gh-pages^{commit}")
plan=$("${archive[@]}" plan --archive-repo . --branch gh-pages --tag "$tag")
field() { python -c 'import json, sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$plan" "$1"; }
if [[ $(field action) == already_archived ]]; then
    echo "$tag is already in the archive"
    exit 0
fi

mkdir -p "$output/bundle" "$output/pages/synapse-channel-fleet/releases"
output=$(cd -- "$output" && pwd)
source_tree=$output/source
git worktree add --quiet --detach "$source_tree" "refs/tags/${tag}^{commit}"
trap 'git worktree remove --force "$source_tree"' EXIT

"${archive[@]}" render-config --source-mkdocs "$source_tree/mkdocs.yml" \
    --output "$output/mkdocs.yml" --tag "$tag"
options=(-b gh-pages -F "$output/mkdocs.yml" --deploy-prefix releases)
names=("$tag")
if [[ $(field update_latest) == True ]]; then
    names+=(latest)
fi
(cd -- "$source_tree" && mike deploy "${options[@]}" --alias-type redirect --update-aliases "${names[@]}")
if [[ $(field set_default) == True ]]; then
    (cd -- "$source_tree" && mike set-default "${options[@]}" latest)
fi

after=$(git rev-parse --verify "refs/heads/gh-pages^{commit}")
"${archive[@]}" verify-transition --archive-repo . --before "$before" --after "$after" --tag "$tag"
git archive gh-pages:releases versions.json "$tag" |
    tar -x -C "$output/pages/synapse-channel-fleet/releases"
git bundle create --quiet "$output/bundle/archive.bundle" "^${before}" refs/heads/gh-pages
python -c 'import json, sys; print(json.dumps(dict(zip(("tag", "before_sha", "after_sha"), sys.argv[1:]))))' \
    "$tag" "$before" "$after" > "$output/bundle/metadata.json"
