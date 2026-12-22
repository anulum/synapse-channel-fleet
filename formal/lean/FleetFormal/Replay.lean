-- SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
-- Proprietary — not open source; licensed per signed agreement only
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- SYNAPSE Fleet — a peer's replayed journal: model and theorems

/-!
What `JournalReplayFollower.poll` does with the events of one peer.

An event is its sequence number and its content. `accept` is the body of the loop in
`poll`, and `poll` keeps its result only when the whole batch was accepted.
-/

namespace Fleet.Replay

variable {C : Type}

/-- An event of one peer: its sequence number and its content. -/
abbrev Event (C : Type) := Nat × C

/-- What a follower holds for one peer. The newest event stands first in `kept`. -/
structure State (C : Type) where
  cursor : Nat
  kept : List (Event C)
  deriving DecidableEq

/-- The content kept for a sequence number. -/
def lookup (q : Nat) : List (Event C) → Option C
  | [] => none
  | (p, c) :: rest => if p = q then some c else lookup q rest

theorem lookup_some_mem {q : Nat} {c : C} :
    ∀ {l : List (Event C)}, lookup q l = some c → (q, c) ∈ l
  | [], h => by simp [lookup] at h
  | (p, d) :: rest, h => by
      unfold lookup at h
      split at h
      · next hp => simp_all
      · exact List.mem_cons_of_mem _ (lookup_some_mem h)

theorem mem_lookup {q : Nat} {c : C} :
    ∀ {l : List (Event C)}, l.Pairwise (fun a b => b.1 < a.1) → (q, c) ∈ l →
      lookup q l = some c
  | [], _, h => by simp at h
  | (p, d) :: rest, ho, h => by
      obtain ⟨hhead, htail⟩ := List.pairwise_cons.mp ho
      unfold lookup
      rcases List.mem_cons.mp h with heq | hmem
      · simp_all
      · have : q < p := hhead _ hmem
        have hne : p ≠ q := by omega
        simpa [hne] using mem_lookup htail hmem

variable [DecidableEq C]

/-- One pass of the loop in `poll`; `none` stands for `JournalIntegrityError`. -/
def accept (s : State C) (e : Event C) : Option (State C) :=
  if e.1 ≤ s.cursor then
    if lookup e.1 s.kept = some e.2 then some s else none
  else some ⟨e.1, e :: s.kept⟩

/-- A whole batch: the state after its last event, or nothing at all. -/
def poll : State C → List (Event C) → Option (State C)
  | s, [] => some s
  | s, e :: rest => (accept s e).bind fun t => poll t rest

/-- Numbers fall strictly along `kept`, and none is above the cursor. -/
def Ordered (s : State C) : Prop :=
  s.kept.Pairwise (fun a b => b.1 < a.1) ∧ ∀ e ∈ s.kept, e.1 ≤ s.cursor

theorem accept_cases {s t : State C} {e : Event C} (h : accept s e = some t) :
    (t = s ∧ e.1 ≤ s.cursor ∧ lookup e.1 s.kept = some e.2) ∨
      (t = ⟨e.1, e :: s.kept⟩ ∧ s.cursor < e.1) := by
  unfold accept at h
  split at h
  · next hle =>
      split at h
      · next hl => exact Or.inl ⟨(Option.some.inj h).symm, hle, hl⟩
      · exact absurd h (by simp)
  · next hgt => exact Or.inr ⟨(Option.some.inj h).symm, by omega⟩

theorem accept_ordered {s t : State C} {e : Event C} (ho : Ordered s)
    (h : accept s e = some t) : Ordered t := by
  rcases accept_cases h with ⟨rfl, -, -⟩ | ⟨rfl, hlt⟩
  · exact ho
  · refine ⟨List.pairwise_cons.mpr ⟨fun b hb => ?_, ho.1⟩, fun b hb => ?_⟩
    · have := ho.2 b hb
      omega
    · rcases List.mem_cons.mp hb with rfl | hb
      · exact Nat.le_refl _
      · have := ho.2 b hb
        show b.1 ≤ e.1
        omega

/-- The first event of a batch and the rest of it. -/
theorem poll_cons {s t : State C} {e : Event C} {rest : List (Event C)}
    (h : poll s (e :: rest) = some t) :
    ∃ m, accept s e = some m ∧ poll m rest = some t :=
  Option.bind_eq_some_iff.mp h

/-- The numbers a follower keeps stay in strict order. -/
theorem poll_ordered {t : State C} :
    ∀ {b : List (Event C)} {s : State C}, Ordered s → poll s b = some t → Ordered t
  | [], _, ho, h => Option.some.inj h ▸ ho
  | _ :: _, _, ho, h => by
      obtain ⟨m, hm, hrest⟩ := poll_cons h
      exact poll_ordered (accept_ordered ho hm) hrest

/-- A cursor never moves back. -/
theorem cursor_monotone {t : State C} :
    ∀ {b : List (Event C)} {s : State C}, poll s b = some t → s.cursor ≤ t.cursor
  | [], _, h => Option.some.inj h ▸ Nat.le_refl _
  | _ :: _, _, h => by
      obtain ⟨m, hm, hrest⟩ := poll_cons h
      have := cursor_monotone hrest
      rcases accept_cases hm with ⟨rfl, -, -⟩ | ⟨rfl, hlt⟩
      · exact this
      · exact Nat.le_trans (Nat.le_of_lt hlt) this

/-- What was kept stays kept, unchanged and in its place: new events only join in front. -/
theorem kept_is_append_only {t : State C} :
    ∀ {b : List (Event C)} {s : State C}, poll s b = some t → s.kept <:+ t.kept
  | [], _, h => Option.some.inj h ▸ List.suffix_refl _
  | _ :: _, _, h => by
      obtain ⟨m, hm, hrest⟩ := poll_cons h
      have := kept_is_append_only hrest
      rcases accept_cases hm with ⟨rfl, -, -⟩ | ⟨rfl, -⟩
      · exact this
      · exact (List.suffix_cons _ _).trans this

/-- Every event of an accepted batch is kept with its content. -/
theorem accepted_events_are_kept {t : State C} :
    ∀ {b : List (Event C)} {s : State C}, poll s b = some t → ∀ e ∈ b, e ∈ t.kept
  | [], _, _, _, he => by simp at he
  | first :: _, _, h, e, he => by
      obtain ⟨m, hm, hrest⟩ := poll_cons h
      rcases List.mem_cons.mp he with rfl | he
      · refine (kept_is_append_only hrest).subset ?_
        rcases accept_cases hm with ⟨rfl, -, hl⟩ | ⟨rfl, -⟩
        · exact lookup_some_mem hl
        · exact List.mem_cons_self
      · exact accepted_events_are_kept hrest e he

/-- Nothing is kept that was neither held before nor fetched. -/
theorem kept_events_were_fetched {t : State C} :
    ∀ {b : List (Event C)} {s : State C}, poll s b = some t → ∀ e ∈ t.kept, e ∈ s.kept ∨ e ∈ b
  | [], _, h, e, he => Or.inl (Option.some.inj h ▸ he)
  | first :: _, _, h, e, he => by
      obtain ⟨m, hm, hrest⟩ := poll_cons h
      rcases kept_events_were_fetched hrest e he with hin | hin
      · rcases accept_cases hm with ⟨rfl, -, -⟩ | ⟨rfl, -⟩
        · exact Or.inl hin
        · rcases List.mem_cons.mp hin with rfl | hin
          · exact Or.inr List.mem_cons_self
          · exact Or.inl hin
      · exact Or.inr (List.mem_cons_of_mem _ hin)

/-- Events that are already kept change nothing, in any order and number. -/
theorem kept_events_replay_without_effect {s : State C} (ho : Ordered s) :
    ∀ {b : List (Event C)}, (∀ e ∈ b, e ∈ s.kept) → poll s b = some s
  | [], _ => rfl
  | e :: _, hb => by
      have he : e ∈ s.kept := hb e List.mem_cons_self
      have hstep : accept s e = some s := by
        simp [accept, ho.2 e he, mem_lookup ho.1 he]
      have hrest := kept_events_replay_without_effect ho
        fun x hx => hb x (List.mem_cons_of_mem e hx)
      simp [poll, hstep, hrest]

/-- A batch that is fetched again changes nothing. -/
theorem replay_is_idempotent {s t : State C} {b : List (Event C)} (ho : Ordered s)
    (h : poll s b = some t) : poll t b = some t :=
  kept_events_replay_without_effect (poll_ordered ho h) (accepted_events_are_kept h)

/-- A sequence number that is kept with one content is refused with another. -/
theorem equivocation_is_refused {s : State C} {b : List (Event C)} {q : Nat} {c d : C}
    (ho : Ordered s) (hkept : (q, c) ∈ s.kept) (hoffered : (q, d) ∈ b) (hne : c ≠ d) :
    poll s b = none := by
  cases h : poll s b with
  | none => rfl
  | some t =>
      have hot := poll_ordered ho h
      have h1 := mem_lookup hot.1 ((kept_is_append_only h).subset hkept)
      have h2 := mem_lookup hot.1 (accepted_events_are_kept h _ hoffered)
      exact absurd (Option.some.inj (h1.symm.trans h2)) hne

/-- An event at or below the cursor that was never kept is refused. -/
theorem unseen_history_is_refused {s : State C} {e : Event C} {rest : List (Event C)}
    (hle : e.1 ≤ s.cursor) (hnew : e ∉ s.kept) : poll s (e :: rest) = none := by
  have : lookup e.1 s.kept ≠ some e.2 := fun h => hnew (lookup_some_mem h)
  simp [poll, accept, hle, this]

/-- Pages do not matter: two batches one after the other are one batch. -/
theorem pages_join (b' : List (Event C)) :
    ∀ (b : List (Event C)) (s : State C), poll s (b ++ b') = (poll s b).bind (poll · b')
  | [], _ => rfl
  | e :: rest, s => by
      cases h : accept s e with
      | none => simp [poll, h]
      | some m => simp [poll, h, pages_join b' rest m]

end Fleet.Replay
