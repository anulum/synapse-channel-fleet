#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — install the locked Linux package-worker environment
set -euo pipefail

profile=${1:?package worker Python profile is required}
if [[ "$profile" == "3.15" ]]; then
    bootstrap="${RUNNER_TEMP:?}/pylock-tools"
    typecheck="$RUNNER_TEMP/typechecked-package"
    python -m venv "$bootstrap"
    python -m venv "$typecheck"
fi

install() {
    if [[ "$profile" == "3.15" ]]; then
        "$bootstrap/bin/python" -m pip install --disable-pip-version-check --require-hashes \
            -r .github/requirements/requirements-dependency-compatibility.txt &&
            "$bootstrap/bin/uv" pip sync --python "$typecheck/bin/python" \
                --require-hashes --only-binary :all: pylock.toml
    else
        python -m pip install --disable-pip-version-check --require-hashes \
            -r .github/requirements/requirements-test.txt
    fi
}

for attempt in 1 2 3; do
    if install; then
        if [[ "$profile" == "3.15" ]]; then
            printf '%s\n' "$typecheck/bin" >> "${GITHUB_PATH:?}"
        fi
        exit 0
    fi
    if [[ "$attempt" == 3 ]]; then
        exit 1
    fi
    sleep "$((attempt * 5))"
done
