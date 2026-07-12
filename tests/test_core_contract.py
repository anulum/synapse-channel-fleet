# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — released Core consumer-contract tests
"""Freeze the released Core seams Fleet consumes across coordinated pin bumps."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import fields
from importlib.metadata import requires, version
from inspect import Parameter, signature
from typing import Any

from synapse_channel.core.federation import FederationBundle, FederationPeer, ScopeGrant
from synapse_channel.core.merkle import MerkleRoot, build_root, root_to_json, run_root, verify_root
from synapse_channel.core.multihub_claim_transport import forward_claim
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult
from synapse_channel.core.multihub_federation import (
    MultiHubAuthorisation,
    authorise_multihub_peer,
)
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import merge_event_logs
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.multihub_wire import LogSnapshot
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.core.protocol import ProtocolNegotiation
from synapse_channel.core.receipt_signing import (
    MerkleSignatureCheck,
    ReceiptSigningKey,
    ReceiptVerificationKey,
    check_receipt_merkle_signature,
    load_receipt_signing_key,
    load_receipt_verification_key,
    sign_merkle_commitment,
)
from synapse_channel.core.tls import MTLSPeerTrustBundle, MTLSTrustedPeer


def _field_names(model: type[Any]) -> set[str]:
    return {field.name for field in fields(model)}


def _parameter_names(callable_object: Callable[..., Any]) -> set[str]:
    return set(signature(callable_object).parameters)


def test_installed_core_matches_the_exact_distribution_pin() -> None:
    """CI and built wheels must exercise the exact Core declared by Fleet."""
    requirements = requires("synapse-channel-fleet") or []
    core_requirements = [item for item in requirements if item.startswith("synapse-channel==")]

    assert len(core_requirements) == 1
    match = re.fullmatch(r"synapse-channel==(\d+\.\d+\.\d+)", core_requirements[0])
    assert match is not None
    assert version("synapse-channel") == match.group(1)


def test_federation_and_mtls_models_retain_fleet_required_fields() -> None:
    """Trust snapshots require these released policy and certificate fields."""
    assert _parameter_names(FederationBundle) >= {"peers"}
    assert _field_names(FederationPeer) >= {
        "domain_id",
        "namespaces",
        "certificate_pins",
        "signing_key_ids",
        "scope_grants",
        "expires_at",
        "revoked",
    }
    assert _field_names(ScopeGrant) >= {"verb", "namespace"}
    assert _field_names(MultiHubAuthorisation) >= {"allowed", "reason", "scope"}
    assert _field_names(MTLSPeerTrustBundle) >= {"peers"}
    assert _field_names(MTLSTrustedPeer) >= {
        "peer_id",
        "certificate_pins",
        "signing_key_ids",
        "projects",
        "revoked",
    }

    authorise = signature(authorise_multihub_peer).parameters
    assert set(authorise) >= {
        "federation",
        "mtls",
        "certificate_pin",
        "domain_id",
        "namespace",
        "signing_key_id",
        "now",
        "signature_ok",
        "acl_ok",
    }
    assert all(
        authorise[name].kind is Parameter.KEYWORD_ONLY
        for name in ("federation", "mtls", "certificate_pin", "domain_id", "namespace")
    )
    assert authorise["signature_ok"].default is True
    assert authorise["acl_ok"].default is True


def test_transport_journal_and_claim_models_retain_consumed_shapes() -> None:
    """Follower, journal, and claim forwarding seams stay source-compatible."""
    assert _parameter_names(network_fetcher) >= {
        "uri",
        "local_id",
        "token",
        "limit",
        "timeout",
        "authoriser",
        "connector",
        "protocol_warning_sink",
        "clock",
    }
    assert _parameter_names(forward_claim) >= {
        "request",
        "uri",
        "local_id",
        "token",
        "timeout",
        "connector",
    }
    assert _parameter_names(fold_observed_state) >= {"events"}
    assert _parameter_names(merge_event_logs) >= {"logs"}
    assert _parameter_names(build_root) >= {"events", "through_seq"}
    assert _parameter_names(root_to_json) == {"root"}
    assert _parameter_names(run_root) >= {"db_path", "through_seq", "key_file"}
    assert _parameter_names(verify_root) == {"root", "expected"}
    assert _parameter_names(check_receipt_merkle_signature) == {"receipt", "trusted_keys"}
    assert _parameter_names(load_receipt_signing_key) == {"path"}
    assert _parameter_names(load_receipt_verification_key) == {"path"}
    assert _parameter_names(sign_merkle_commitment) == {"merkle", "key"}

    assert StoredEvent._fields == ("seq", "ts", "kind", "payload")
    assert _field_names(MerkleRoot) >= {
        "root",
        "tree_size",
        "first_seq",
        "last_seq",
        "through_seq",
    }
    assert _field_names(ReceiptSigningKey) == {"key_id", "private_key"}
    assert _field_names(ReceiptVerificationKey) == {"key_id", "public_key"}
    assert MerkleSignatureCheck._fields == ("status", "reason", "key_id")
    assert _field_names(LogSnapshot) >= {"events", "next_cursor", "log_end_seq"}
    assert _field_names(ProtocolNegotiation) >= {
        "local_version",
        "peer_version",
        "effective_version",
        "warning",
    }
    assert _field_names(ClaimForwardRequest) >= {"namespace", "claimant", "task_id", "claim"}
    assert _field_names(ClaimForwardResult) >= {
        "granted",
        "task_id",
        "namespace",
        "owner_hub_id",
        "detail",
        "grant",
    }
