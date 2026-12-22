-- SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
-- Proprietary — not open source; licensed per signed agreement only
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- SYNAPSE Fleet — every claimed theorem, for tools/check_lean_axioms.py
import FleetFormal

#print axioms Fleet.Replay.poll_ordered
#print axioms Fleet.Replay.cursor_monotone
#print axioms Fleet.Replay.kept_is_append_only
#print axioms Fleet.Replay.accepted_events_are_kept
#print axioms Fleet.Replay.kept_events_were_fetched
#print axioms Fleet.Replay.kept_events_replay_without_effect
#print axioms Fleet.Replay.replay_is_idempotent
#print axioms Fleet.Replay.equivocation_is_refused
#print axioms Fleet.Replay.unseen_history_is_refused
#print axioms Fleet.Replay.pages_join
