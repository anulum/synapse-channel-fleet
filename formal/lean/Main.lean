-- SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
-- Proprietary — not open source; licensed per signed agreement only
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- SYNAPSE Fleet — lake exe conformance: the model's answers over a small domain, in full
import FleetFormal

open Fleet.Replay

/-- Two contents of an event are enough: only their equality matters to the model. -/
def events : List (Event Char) :=
  [1, 2, 3].flatMap fun seq => ['a', 'b'].map fun content => (seq, content)

/-- Every batch of exactly `n` events. -/
def batchesOf : Nat → List (List (Event Char))
  | 0 => [[]]
  | n + 1 => events.flatMap fun e => (batchesOf n).map (e :: ·)

/-- A new follower, then three that a checkpoint seeded. -/
def starts : List (State Char) :=
  [⟨0, []⟩, ⟨2, []⟩, ⟨2, [(2, 'a')]⟩, ⟨2, [(2, 'a'), (1, 'b')]⟩]

def showEvents (items : List (Event Char)) : String :=
  String.join (items.map fun e => s!"{e.1}{e.2}")

/-- The cursor and the kept events, oldest first; `refused` when the batch was not taken. -/
def showResult : Option (State Char) → String
  | none => "refused"
  | some s => s!"{s.cursor}:{showEvents s.kept.reverse}"

def quoted (items : List String) : String :=
  ",\n    ".intercalate (items.map fun s => "\"" ++ s ++ "\"")

def main : IO Unit := do
  let batches := [0, 1, 2, 3].flatMap batchesOf
  IO.println "{"
  IO.println "  \"schema\": \"fleet-lean-conformance.v1\","
  IO.println s!"  \"starts\": [\n    {quoted (starts.map (showResult ∘ some))}\n  ],"
  IO.println s!"  \"batches\": [\n    {quoted (batches.map showEvents)}\n  ],"
  let results := starts.map fun s => " ".intercalate (batches.map fun b => showResult (poll s b))
  IO.println s!"  \"results\": [\n    {quoted results}\n  ]"
  IO.println "}"
