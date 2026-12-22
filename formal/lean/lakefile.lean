-- SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
-- Proprietary — not open source; licensed per signed agreement only
-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
-- © Code 2020–2026 Miroslav Šotek. All rights reserved.
-- ORCID: 0009-0009-3560-0851
-- Contact: www.anulum.li | protoscience@anulum.li
-- SYNAPSE Fleet — Lake package of the proofs
import Lake
open Lake DSL

package fleet_formal

@[default_target]
lean_lib FleetFormal

lean_exe conformance where
  root := `Main
