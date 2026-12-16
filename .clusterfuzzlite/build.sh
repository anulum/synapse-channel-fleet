#!/bin/bash -eu
# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — build the licence and journal fuzzer and its seed corpus
#
# The harness imports Fleet from src/ and its runtime dependencies (Core,
# cryptography, pydantic) from the hash-locked test lock; nothing unhashed is
# installed. It loads Atheris through importlib, which PyInstaller cannot see,
# so --hidden-import bundles it. The seeds reach every target of the harness.
python3 -m pip install --no-deps --require-hashes -r .github/requirements/requirements-test.txt
compile_python_fuzzer tools/fuzz_fleet_inputs.py --paths=src --hidden-import=atheris
PYTHONPATH=src python3 tools/fuzz_fleet_inputs.py --write-seeds "$WORK/fuzz_fleet_inputs_seeds"
python3 -m zipfile -c "$OUT/fuzz_fleet_inputs_seed_corpus.zip" "$WORK"/fuzz_fleet_inputs_seeds/*
