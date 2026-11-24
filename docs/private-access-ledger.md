<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Private-access ledger

A module that reads or writes another object's private member depends on that
object's internals. Fleet holds every such access to a reviewed ledger,
`tools/private_access_budget.toml`, checked by `tools/check_private_access.py`.
This gate measures private access only. The open-source core's other structure
measures are not part of Fleet's gate.

## What counts as an access

The rule is the core's own, copied from SYNAPSE CHANNEL commit `e637867c`
(`tools/structure_measures.py`, `_private_access_names`). The tool's module
docstring quotes the SHA-256 digest of that source text. A test pins the copy:
the core's text is embedded, its digest is checked, and its statements must
equal the tool's.

- An attribute access `owner.attr` counts when `owner` is a bare name, `attr`
  starts with `_`, and `attr` is not a dunder (`__name__`).
- `self._x` and `cls._x` never count.
- `a.b._c` does not count, because its owner is not a bare name.
- Each occurrence counts. The report gives the module, the spelling and the number
  of occurrences.

The measure is syntactic. An instance of the module's own class, bound to
another name, still counts. That is why `federation_trust.py` has module-scoped
allowances for the three attributes its `load` classmethod sets on the new
instance.

## The ledger

```toml
schema = 1
roots = ["src/synapse_fleet", "tools"]

[allowed_private_access]
names = ["argparse._SubParsersAction"]          # allowed in every measured module

[allowed_private_access.modules]
"src/synapse_fleet/federation_trust.py" = ["trust._trust_config"]   # this module only

[[exceptions]]
unit = "src/synapse_fleet/federation_trust.py::trust._trust_config"
measure = "configuration"
allowed = 0
reason = "why the access is accepted"
owner = "seat that reviews it"
review_by = "YYYY-MM-DD"
```

- **Allowances** come in two kinds. A global spelling is allowed in every measured
  module. A module-scoped spelling is allowed only in its module; the same spelling
  elsewhere still counts.
- **Exceptions.** Every allowance needs its own `[[exceptions]]` entry, with
  exactly the six keys shown. A global allowance's unit is its spelling. A
  module-scoped allowance's unit is `path::spelling`.
- **Roots.** `roots` must keep `src/synapse_fleet` and `tools`. Further roots may
  be added.
- **No other content.** Any other key, measure or schema is refused as
  `ledger_malformed`. So are an empty or duplicated name, an empty module list, a
  non-zero `allowed` and a date that is not ISO.
- **One kind of allowance per spelling.** A spelling allowed both globally and for
  a module is refused as `ledger_malformed`. The global allowance already covers
  every module, and the overlap would hide a stale global one.

## What the check refuses

| Code | Meaning |
|---|---|
| `unlisted_private_access` | an access no allowance covers (unit `path::owner.attr`) |
| `allowed_module_missing` | a module-scoped allowance names a path that is not measured |
| `stale_allowed_private` | an allowance that no measured module uses |
| `allowance_without_exception` | an allowance with no exception |
| `exception_unused` | an exception that names no allowance |
| `exception_expired` | an exception whose `review_by` is in the past |

## What makes the check unable to judge (exit 2)

| Code | Meaning |
|---|---|
| `ledger_missing` | the ledger file cannot be read |
| `ledger_malformed` | the ledger does not follow the schema above, drops a required root, or allows one spelling both globally and for a module |
| `root_missing` | a measured root is not a directory |
| `source_unreadable` | a module below a root is not valid UTF-8 Python |

**Why every allowance needs an exception.** The core refuses an allowance added
since a baseline commit without an exception. Fleet requires the exception for
every allowance instead, so the plain `--check` that CI runs, which has no
history, still refuses an allowance added silently.

## Running it

```sh
python tools/check_private_access.py --check
```

- **What it reads.** The check judges the working tree against its ledger.
  - Every `*.py` file below a root is measured, tracked or not.
  - An untracked module can therefore add a refusal, but it can never hide a
    tracked access.
- **No history or `git`.** The check needs neither. Every allowance carries its
  exception and the required roots are fixed in the tool, so a plain check of any
  tree refuses what a comparison with its parent would.
  - To judge each commit of a range, run the check on each commit's checkout.
- **Exit status:** `0` when the ledger holds, `1` on violations, `2` when it
  cannot judge.

CI runs `--check` in the `checks` job, `tools/check_ci_contract.py` keeps the step
there, and a pre-commit hook runs it before a commit.

## Changing the ledger

- **Add an allowance** only together with its exception, naming the reason, the
  reviewing owner and a review date.
- **Remove an access** and then remove its allowance and exception in the same
  commit, because the check refuses a stale allowance.
- **An exception past its date** fails the check until it is reviewed again or
  removed.
- **If the core changes its rule,** Fleet follows in its own commit. The tool, its
  test vector and the digest in the docstring all change together.
