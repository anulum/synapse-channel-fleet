#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build and install with the job's hash-locked toolchain
set -euo pipefail

interpreter=${1:?expected the job Python interpreter}
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT

# The job already installed build, setuptools and wheel from its lock.
# Do not start another resolver for the project's build requirements.
export PIP_NO_INDEX=1
"$interpreter" -m build --wheel --no-isolation --outdir "$workspace"
cd -- "$workspace"
shopt -s nullglob
wheels=(*.whl)
if [[ ${#wheels[@]} != 1 || ${wheels[0]} != synapse_channel_fleet-*.whl ]]; then
    echo "expected one Fleet wheel" >&2
    exit 1
fi

# Bind pip to the exact local output, with no index or dependency resolution.
# Python computes the digest: macOS runners have no sha256sum.
digest=$("$interpreter" -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "${wheels[0]}")
printf './%s --hash=sha256:%s\n' "${wheels[0]}" "$digest" > local-wheel.txt
"$interpreter" -m pip install --disable-pip-version-check --no-index --no-deps \
    --require-hashes -r local-wheel.txt
