# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — loading the follower's identity key (F06-PROXY-FOLLOWER-IDENTITY)
"""The configured key signs frames a hub verifies; an unusable key fails closed."""

import time

import pytest
from synapse_channel.core.identity_binding import (
    enroll_identity_key,
    load_identity_trust_bundle,
    verify_registration,
)
from synapse_channel.core.identity_keys import (
    generate_signing_key,
    public_key_b64,
    write_signing_key,
)
from synapse_channel.core.message_auth import SignedEventVerificationResult

from synapse_fleet.fleet_config import (
    FleetConfig,
    FleetConfigError,
    IdentityKeyConfig,
    SchedulerConfig,
)
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_identity_config import configured_signer

LOCAL_ID = "fleet-a"


def _config(tmp_path, identity):
    return FleetConfig(
        path=tmp_path / "fleet.json",
        local_id=LOCAL_ID,
        state_dir=tmp_path / "state",
        licence_file=tmp_path / "fleet.licence.json",
        licence_trust_store=tmp_path / "licence-trust.json",
        scheduler=SchedulerConfig(
            max_concurrency=1, max_pages=1, max_events=1, max_peer_seconds=1.0
        ),
        journal=JournalPolicy(),
        peers=(),
        identity=identity,
    )


def test_no_identity_block_means_unsigned_frames(tmp_path):
    assert configured_signer(_config(tmp_path, None)) is None


def test_the_configured_key_signs_a_frame_the_hub_trust_bundle_verifies(tmp_path):
    key = generate_signing_key()
    write_signing_key(tmp_path / "fleet-a.pem", key)
    trust = tmp_path / "identity-trust.json"
    enroll_identity_key(
        trust, key_id="fleet-a-key", public_key_b64=public_key_b64(key), senders=[LOCAL_ID]
    )
    signer = configured_signer(
        _config(tmp_path, IdentityKeyConfig(tmp_path / "fleet-a.pem", "fleet-a-key"))
    )
    assert signer is not None
    assert signer.key_id == "fleet-a-key"
    frame = signer.sign({"type": "heartbeat", "sender": LOCAL_ID})
    verdict = verify_registration(
        frame,
        trust_bundle=load_identity_trust_bundle(trust),
        now=time.time(),
        required_sender=LOCAL_ID,
    )
    assert verdict is SignedEventVerificationResult.VALID


def test_a_missing_or_shared_key_file_fails_closed_without_key_material(tmp_path):
    missing = IdentityKeyConfig(tmp_path / "absent.pem", "fleet-a-key")
    with pytest.raises(FleetConfigError, match="identity key_file is unusable") as refused:
        configured_signer(_config(tmp_path, missing))
    assert refused.value.__cause__ is None

    shared = tmp_path / "shared.pem"
    write_signing_key(shared, generate_signing_key())
    pem = shared.read_text(encoding="utf-8")
    shared.chmod(0o640)
    with pytest.raises(FleetConfigError, match="identity key_file is unusable") as refused:
        configured_signer(_config(tmp_path, IdentityKeyConfig(shared, "fleet-a-key")))
    body = "".join(line for line in pem.splitlines() if not line.startswith("-----"))
    assert body not in str(refused.value)
