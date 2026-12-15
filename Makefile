# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — developer task runner

PY ?= python
SRC := src tests tools

.DEFAULT_GOAL := help

.PHONY: help install install-hooks lint fmt typecheck contract preflight test docs-build build clean

help: ## Show the available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

install: ## Install the hash-locked toolchain, then Fleet (editable)
	$(PY) -m pip install --require-hashes -r requirements-dev.txt
	$(PY) -m pip install --no-deps -e .

install-hooks: ## Install the commit, commit-msg and push hooks
	$(PY) -m pre_commit install --hook-type pre-commit --hook-type commit-msg --hook-type pre-push

lint: ## Check style (Ruff lint and format check)
	$(PY) -m ruff check $(SRC)
	$(PY) -m ruff format --check $(SRC)

fmt: ## Fix style (Ruff lint --fix and format)
	$(PY) -m ruff check --fix $(SRC)
	$(PY) -m ruff format $(SRC)

typecheck: ## Strict mypy over the package and the tooling
	$(PY) -m mypy
	$(PY) -m mypy --strict --explicit-package-bases tools/*.py

contract: ## The CI contract, licence boundary and private-access ledger
	$(PY) tools/check_ci_contract.py .
	$(PY) tools/check_licence_boundary.py .
	$(PY) tools/check_private_access.py --check

preflight: ## Every commit and push hook over all files (no test run)
	$(PY) tools/preflight.py

test: ## The full test suite with the coverage gate (hosted CI runs it on every push)
	$(PY) -m pytest

docs-build: ## Build the documentation site strictly
	$(PY) -m mkdocs build --strict

build: ## Build the sdist and wheel
	$(PY) -m build

clean: ## Remove build artefacts and caches
	rm -rf build dist site .pytest_cache .ruff_cache .mypy_cache .coverage htmlcov
