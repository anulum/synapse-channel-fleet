#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — installed-wheel dependency compatibility checks
set -euo pipefail

resolution=${1:?usage: run_dependency_compatibility.sh RESOLUTION WHEEL OUTPUT_DIR}
case "$resolution" in
  lowest-direct|highest) ;;
  *) echo "Unknown dependency resolution: $resolution" >&2; exit 2 ;;
esac
wheel=$(realpath -e -- "${2:?supply the built Fleet wheel}")
output=${3:?supply a fresh output directory}
mkdir -- "$output"
output=$(realpath -e -- "$output")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

tooling_python=$(command -v python)
tooling_site=$("$tooling_python" -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
runtime="$output/runtime"
trap 'rm -rf -- "$runtime"' EXIT

for profile in base otel; do
    report="$output/$profile"
    mkdir -- "$report"
    uv venv --no-python-downloads --python "$tooling_python" "$runtime"
    python_bin="$runtime/bin/python"

    extras=()
    tests=(
        tests/test_core_contract.py
        tests/test_pinned_transport_lifecycle.py
        tests/test_pool_live_e2e.py
    )
    if [ "$profile" = otel ]; then
        extras=(--extra otel)
        tests=(tests/test_otel_capture.py tests/test_cross_hub_otel_federated_trace.py)
    fi

    # Core's transitive OpenTelemetry dependencies must also resolve at
    # Fleet's direct proto floor. lowest-direct alone can move that floor up.
    floors=()
    if [ "$resolution" = lowest-direct ]; then
        "$tooling_python" -I - "$profile" > "$report/direct-floors.txt" <<'PY'
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
dependencies = project["dependencies"]
if sys.argv[1] == "otel":
    dependencies += project["optional-dependencies"]["otel"]
for dependency in dependencies:
    requirement = Requirement(dependency)
    floors = [Version(spec.version) for spec in requirement.specifier if spec.operator == ">="]
    if floors:
        marker = f"; {requirement.marker}" if requirement.marker else ""
        print(f"{requirement.name}=={max(floors)}{marker}")
PY
        floors=(--constraint "$report/direct-floors.txt")
    fi

    uv pip compile pyproject.toml "${extras[@]}" "${floors[@]}" \
        --resolution "$resolution" --only-binary=:all: --generate-hashes --no-header \
        --python "$python_bin" --output-file "$report/resolved.txt"
    uv pip install --python "$python_bin" --require-hashes \
        --only-binary=:all: -r "$report/resolved.txt"
    "$tooling_python" -I - "$wheel" > "$report/built-wheel.txt" <<'PY'
import hashlib
import sys
from pathlib import Path

wheel = Path(sys.argv[1])
with wheel.open("rb") as source:
    digest = hashlib.file_digest(source, "sha256").hexdigest()
print(f"synapse-channel-fleet @ {wheel.as_uri()}#sha256={digest}")
PY
    uv pip install --python "$python_bin" --require-hashes --no-deps -r "$report/built-wheel.txt"
    uv pip check --python "$python_bin"
    uv pip list --python "$python_bin" --format json > "$report/installed.json"

    # Append pytest's environment behind the installed runtime packages.
    env -u PYTHONPATH -u PYTEST_ADDOPTS PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
        PATH="$runtime/bin:$PATH" "$python_bin" -I -c '
from pathlib import Path
import sys

import synapse_fleet

package = Path(synapse_fleet.__file__).resolve()
if not package.is_relative_to(sys.prefix):
    raise SystemExit(f"Fleet must be imported from the installed wheel: {package}")
sys.path.append(sys.argv.pop(1))
import pytest

raise SystemExit(pytest.main(sys.argv[1:]))
' "$tooling_site" -q -p no:cacheprovider -p pytest_asyncio.plugin \
        --basetemp "$report/pytest" --junitxml "$report/runtime-tests.xml" "${tests[@]}"

    "$python_bin" -I - "$report/runtime-tests.xml" <<'PY'
import sys
from xml.etree import ElementTree

suite = ElementTree.parse(sys.argv[1]).getroot().find("testsuite")
if suite is None or suite.get("skipped") != "0":
    raise SystemExit("Every selected dependency compatibility test must run.")
PY
    rm -rf -- "$runtime" "$report/pytest"
done
