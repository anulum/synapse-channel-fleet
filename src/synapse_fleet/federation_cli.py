# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federation certificate and signing-key lifecycle CLI
"""Operator ``federation`` CLI command over ``cert_lifecycle``."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from functools import partial

from synapse_channel.federation_api.models import (
    FederationRecord,
)

from synapse_fleet.cert_lifecycle import (
    CertLifecycleError,
    RotationState,
    add_certificate_pin,
    add_signing_key,
    apply_to_store,
    load_rotation_states,
    pin_for_certfile,
    remove_certificate_pin,
    remove_signing_key,
    set_revoked,
)


def _print_rotation_state(state: RotationState) -> None:
    """Print one rotation state as an operator line."""
    expiry = "never"
    if state.days_until_expiry is not None:
        expiry = f"{state.days_until_expiry:.1f}d"
    flag = " REVOKED" if state.revoked else ""
    print(
        f"{state.domain_id}: pins={len(state.certificate_pins)}"
        f" keys={len(state.signing_key_ids)} expiry={expiry}{flag}"
    )


def _rotation_state_to_dict(state: RotationState) -> dict[str, object]:
    """Return a JSON-shaped mapping of a rotation state."""
    return {
        "domain_id": state.domain_id,
        "certificate_pins": list(state.certificate_pins),
        "signing_key_ids": list(state.signing_key_ids),
        "expires_at": state.expires_at,
        "days_until_expiry": state.days_until_expiry,
        "revoked": state.revoked,
    }


def _federation_mutation(
    args: argparse.Namespace,
) -> Callable[[FederationRecord], FederationRecord]:
    """Build the record transform for a mutating federation action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``federation`` arguments (not ``list``).

    Returns
    -------
    Callable[[FederationRecord], FederationRecord]
        The lifecycle transform to apply.

    Raises
    ------
    CertLifecycleError
        If a pin cannot be computed from the given certificate.
    """
    if args.fed_action == "add-pin":
        pin = args.pin if args.pin else pin_for_certfile(args.certfile)
        return partial(add_certificate_pin, pin=pin)
    if args.fed_action == "remove-pin":
        pin = args.pin if args.pin else pin_for_certfile(args.certfile)
        return partial(remove_certificate_pin, pin=pin)
    if args.fed_action == "add-key":
        return partial(add_signing_key, key_id=args.key_id)
    if args.fed_action == "remove-key":
        return partial(remove_signing_key, key_id=args.key_id)
    return partial(set_revoked, revoked=args.fed_action == "revoke")


def run_federation_command(args: argparse.Namespace) -> int:
    """Run one federation lifecycle action.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed ``federation`` arguments.

    Returns
    -------
    int
        ``0`` on success, ``1`` on a lifecycle error.
    """
    try:
        if args.fed_action == "list":
            states = load_rotation_states(args.federation_store, now=time.time())
            if args.json:
                print(json.dumps([_rotation_state_to_dict(s) for s in states], sort_keys=True))
            else:
                for state in states:
                    _print_rotation_state(state)
            return 0

        result = apply_to_store(
            args.federation_store, args.domain, _federation_mutation(args), now=time.time()
        )
    except CertLifecycleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _print_rotation_state(result)
    return 0
