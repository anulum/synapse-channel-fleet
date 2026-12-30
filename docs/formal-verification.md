<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — formal verification of the journal replay
-->

# Formal verification

The rules by which Fleet replays the journal of a peer are proved in Lean 4. The
package lives in `formal/lean`. It uses core Lean only, with no Mathlib, on the
toolchain pinned in `formal/lean/lean-toolchain`.

## What is proved, and what is not

The theorems are about a **model** written in Lean, not about the Python code
itself. The model follows the loop in `JournalReplayFollower.poll`
(`src/synapse_fleet/journal_replay.py`) for one peer. An event is its sequence
number and its content. A follower holds a cursor and the events it has kept.
Python and the model are tied together by a test, not by a proof:

- **The table.** `lake exe conformance` computes the model's answer to every
  batch of up to three events, with three sequence numbers and two contents. It
  starts from a new follower and from three that a checkpoint seeded: 1,036
  cases in `formal/lean/conformance.json`.
- **The two checks.** `tests/test_lean_conformance.py` asks the real follower the
  same questions and requires the same cursor, the same kept events and the same
  refusals. The `formal` workflow computes the table again and fails when it
  differs from the committed one. A change on either side therefore fails CI.

Not in the model: the public view that decides whether two contents are the
same, the files and locks of a journal, its checksums, its retention, and the
network. Those are covered by tests.

## Theorems

`Ordered` means that the numbers of the kept events rise strictly and none is
above the cursor. A new follower is ordered. The constructor refuses a checkpoint
seed with a repeated event or with one above the cursor.

| Theorem | What it says |
|---|---|
| `Fleet.Replay.poll_ordered` | An accepted batch leaves an ordered follower ordered. |
| `Fleet.Replay.cursor_monotone` | A cursor never moves back. |
| `Fleet.Replay.kept_is_append_only` | What was kept stays kept, unchanged and in its place. |
| `Fleet.Replay.accepted_events_are_kept` | Every event of an accepted batch is kept with its content. |
| `Fleet.Replay.kept_events_were_fetched` | Nothing is kept that was neither held before nor fetched. |
| `Fleet.Replay.kept_events_replay_without_effect` | Events that are already kept change nothing, in any order and number. |
| `Fleet.Replay.replay_is_idempotent` | A batch that is fetched again changes nothing. |
| `Fleet.Replay.equivocation_is_refused` | A kept sequence number is refused with another content. |
| `Fleet.Replay.unseen_history_is_refused` | A new event at or below the cursor is refused. |
| `Fleet.Replay.pages_join` | Two batches one after the other have the effect of one: page sizes do not matter. |

Together they say what the journal promises an operator. A daemon that restarts,
fetches a page twice or reads the same log with another page size ends with the
same events. A peer that changes an event it already served is refused, and so
is one that adds an event behind the cursor.

Every theorem depends only on Lean's standard axioms (`propext`,
`Classical.choice`, `Quot.sound`). `formal/lean/Axioms.lean` prints them, and
`tools/check_lean_axioms.py` refuses any other axiom, `sorry`, `admit` and
`native_decide`.

## Run it yourself

With [elan](https://github.com/leanprover/elan) installed:

```bash
cd formal/lean
lake build --wfail
lake env leanchecker FleetFormal
lake env lean Axioms.lean > axioms.txt
python ../../tools/check_lean_axioms.py --report axioms.txt --root .
lake exe conformance | diff -u conformance.json -
```

Lean only warns about an unproved theorem (`sorry`). `--wfail` ends the build
on every warning, here and in the hosted job.
