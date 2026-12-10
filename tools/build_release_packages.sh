#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build the private wheel and source archive from an exact Git object
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
output=$(realpath -m -- "${1:?usage: build_release_packages.sh NEW_OUTPUT_DIR}")
revision=$(git -C "$repo" rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git -C "$repo" show -s --format=%ct "$revision")
export SOURCE_DATE_EPOCH

mkdir -- "$output"
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
source_tree="$workspace/source"
raw="$workspace/raw"
mkdir -- "$source_tree" "$raw"
git -C "$repo" archive "$revision" | tar -xf - -C "$source_tree"

cd -- "$source_tree"
python -m build --sdist --no-isolation --outdir "$raw"
python -m build --wheel --no-isolation --outdir "$output"

shopt -s nullglob
sdists=("$raw"/*.tar.gz)
wheels=("$output"/*.whl)
if [[ ${#sdists[@]} -ne 1 || ${#wheels[@]} -ne 1 ]]; then
    echo "Expected exactly one built wheel and one raw source archive." >&2
    exit 1
fi
python tools/repack_sdist.py \
    --input "${sdists[0]}" \
    --output "$output/$(basename -- "${sdists[0]}")" \
    --source-date-epoch "$SOURCE_DATE_EPOCH"
