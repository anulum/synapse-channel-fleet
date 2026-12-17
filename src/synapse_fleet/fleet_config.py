# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict versioned per-peer configuration
"""Decode Fleet runtime configuration without coercion or inline secrets."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from synapse_fleet.journal_policy import MAX_SEGMENT_MAX_BYTES, JournalPolicy
from synapse_fleet.peer_identity import PEER_ID_PATTERN
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_regular_file_nofollow
from synapse_fleet.spend_keys import RevocationKeyError, revocation_keys

FLEET_CONFIG_VERSION = 3
"""Current Fleet runtime-configuration schema version."""

SUPPORTED_FLEET_CONFIG_VERSIONS = frozenset({2, FLEET_CONFIG_VERSION})
"""Versions that load. Version 2 has no ``spend`` section, so it loads with spend disabled."""

_REQUIRED_TOP_LEVEL_FIELDS = frozenset(
    {
        "version",
        "local_id",
        "state_dir",
        "licence_file",
        "licence_trust_store",
        "scheduler",
        "peers",
    }
)
_TOP_LEVEL_FIELDS = _REQUIRED_TOP_LEVEL_FIELDS | {
    "journal",
    "identity",
    "local_hub",
    "pool_links",
    "spend",
}
_SPEND_FIELDS = frozenset({"revocation_store", "revocation_keys"})
_SCHEDULER_FIELDS = frozenset({"max_concurrency", "max_pages", "max_events", "max_peer_seconds"})
_JOURNAL_FIELDS = frozenset({"segment_max_bytes", "segment_max_events"})
_IDENTITY_FIELDS = frozenset({"key_file", "key_id"})
_LOCAL_HUB_FIELDS = frozenset({"uri", "agent", "token_file", "message_auth_key_file", "identity"})
_REQUIRED_LOCAL_HUB_FIELDS = frozenset({"uri", "agent", "message_auth_key_file"})
_POOL_LINK_FIELDS = frozenset({"peer", "alias", "pool"})
_PEER_FIELDS = frozenset(
    {
        "id",
        "uri",
        "token_file",
        "client_certificate_file",
        "client_key_file",
        "interval",
        "limit",
        "trust",
        "health",
    }
)
_REQUIRED_PEER_FIELDS = frozenset({"id", "uri", "interval", "limit"})
_TRUST_FIELDS = frozenset({"config", "federation_store"})
_HEALTH_FIELDS = frozenset({"token_file"})
_INLINE_SECRET_FIELDS = frozenset({"token", "secret", "password", "bearer"})
_AGENT_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# Core's entitlement-advert alias rule and spend pool id rule.
_POOL_ALIAS_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")
_POOL_ID_PATTERN = re.compile(r"[A-Za-z0-9._:/@-]{1,128}")


class FleetConfigError(RuntimeError):
    """The versioned Fleet runtime configuration is invalid or inaccessible."""


class _DuplicateJsonField(ValueError):
    """Internal signal carrying one duplicate JSON object key."""


@dataclass(frozen=True)
class SchedulerConfig:
    """Global bounded-scheduler settings.

    Attributes
    ----------
    max_concurrency : int
        Shared simultaneous-peer ceiling.
    max_pages : int
        Completed pages per peer and cycle.
    max_events : int
        Newly durable events per peer and cycle.
    max_peer_seconds : float
        Elapsed seconds per peer and cycle.
    """

    max_concurrency: int
    max_pages: int
    max_events: int
    max_peer_seconds: float


@dataclass(frozen=True)
class HealthProbeConfig:
    """Optional probe of a peer hub's Core ``/health`` endpoint.

    Attributes
    ----------
    token_file : Path | None
        Owner-only file holding the hub's metrics bearer token (Core
        ``--metrics-token-file``), or ``None`` for an endpoint without a token.
    """

    token_file: Path | None


@dataclass(frozen=True)
class IdentityKeyConfig:
    """The follower's own identity key, enrolled on peer hubs for ``local_id``.

    Attributes
    ----------
    key_file : Path
        Owner-only Ed25519 PKCS#8 PEM private key.
    key_id : str
        Key id the peer hubs' identity trust bundles know the key by.
    """

    key_file: Path
    key_id: str


@dataclass(frozen=True)
class LocalHubConfig:
    """The Core endpoint of this hub, where fetched attachments are committed.

    Attributes
    ----------
    uri : str
        The local hub's WebSocket URI. A ``wss://`` hub must present a
        certificate the system trust store accepts.
    agent : str
        Name part of the importing identity: an object of project ``P`` is
        committed by ``P/<agent>``, because Core lets only a member of a project
        write to that project's attachment store.
    message_auth_key_file : Path
        Owner-only file holding one ``KEY_ID:SECRET`` line, the per-message key
        the local hub enrolled for the importing identities.
    token_file : Path | None, default=None
        Owner-only bearer token file, or ``None`` for a hub without tokens.
    identity : IdentityKeyConfig | None, default=None
        Identity key for a hub that requires connection-identity binding.
    """

    uri: str
    agent: str
    message_auth_key_file: Path
    token_file: Path | None = None
    identity: IdentityKeyConfig | None = None

    def identity_for(self, scope: str) -> str:
        """Return the identity that commits objects of project ``scope``."""
        return f"{scope}/{self.agent}"


@dataclass(frozen=True)
class PoolLinkConfig:
    """An operator's link from one peer's advertised pool alias to its spend pool id.

    Attributes
    ----------
    peer_id : str
        The configured peer that owns the pool and advertises the alias.
    alias : str
        The alias of the peer's entitlement advertisement.
    pool_id : str
        The spend pool id the owner answers ``status`` reads for.
    """

    peer_id: str
    alias: str
    pool_id: str


@dataclass(frozen=True)
class SpendConfig:
    """Where this follower keeps owner revocations, and the keys that may sign them.

    Attributes
    ----------
    revocation_store : Path
        Owner-only directory of verified owner revocations.
    revocation_keys : Mapping[str, str]
        Pinned operator keys, key id to base64 raw Ed25519 public key; at least one.
        A revocation verifies only under one of them.
    """

    revocation_store: Path
    revocation_keys: Mapping[str, str]


@dataclass(frozen=True)
class PeerConfig:
    """Strict configuration for one followed peer.

    Attributes
    ----------
    peer_id : str
        Unique peer identifier and journal key.
    uri : str
        Peer WebSocket URI.
    token_file : Path | None
        Owner-only token file, or ``None`` for an open peer.
    client_certificate_file : Path | None
        Owner-only client-certificate chain presented to this peer.
    client_key_file : Path | None
        Owner-only private key paired with ``client_certificate_file``.
    interval : float
        Successful-poll interval in seconds.
    limit : int
        Maximum events in one transport page.
    trust_config : Path | None
        Optional strict trust configuration reference.
    federation_store : Path | None
        Optional federation-store reference paired with ``trust_config``.
    health : HealthProbeConfig | None, default=None
        Optional ``/health`` probe the doctor uses to read the peer hub's
        cross-hub forward backlog.
    """

    peer_id: str
    uri: str
    token_file: Path | None
    client_certificate_file: Path | None
    client_key_file: Path | None
    interval: float
    limit: int
    trust_config: Path | None
    federation_store: Path | None
    health: HealthProbeConfig | None = None


@dataclass(frozen=True)
class FleetConfig:
    """Validated runtime configuration for one Fleet daemon.

    Attributes
    ----------
    path : Path
        Source document path.
    local_id : str
        Identity presented to peer hubs.
    state_dir : Path
        Durable journal and status directory.
    licence_file : Path
        Owner-only offline signed licence document.
    licence_trust_store : Path
        Operator-controlled licence-signing public keys.
    scheduler : SchedulerConfig
        Global bounded-work settings.
    journal : JournalPolicy
        Immutable-segment rotation limits.
    peers : tuple[PeerConfig, ...]
        Non-empty, unique peer entries in operator order.
    identity : IdentityKeyConfig | None, default=None
        Optional identity key signing every peer's pull frames.
    local_hub : LocalHubConfig | None, default=None
        Optional local Core endpoint for committing fetched attachments.
    pool_links : tuple[PoolLinkConfig, ...], default=()
        Operator links from advertised pool aliases to spend pool ids.
    spend : SpendConfig | None, default=None
        The revocation store and its pinned keys, or ``None`` when spend is
        disabled. Without it no reservation is sent.
    version : int, default=FLEET_CONFIG_VERSION
        The document's schema version.
    """

    path: Path
    local_id: str
    state_dir: Path
    licence_file: Path
    licence_trust_store: Path
    scheduler: SchedulerConfig
    journal: JournalPolicy
    peers: tuple[PeerConfig, ...]
    identity: IdentityKeyConfig | None = None
    local_hub: LocalHubConfig | None = None
    pool_links: tuple[PoolLinkConfig, ...] = ()
    spend: SpendConfig | None = None
    version: int = FLEET_CONFIG_VERSION


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonField(key)
        result[key] = value
    return result


def _parse_json(raw: bytes) -> dict[str, object]:
    """Decode one UTF-8 JSON object with duplicate-key detection."""
    try:
        document: object = json.loads(raw, object_pairs_hook=_object_without_duplicates)
    except _DuplicateJsonField as exc:
        raise FleetConfigError(f"fleet config contains duplicate field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FleetConfigError(
            f"fleet config is not valid JSON at line {getattr(exc, 'lineno', '?')}, "
            f"column {getattr(exc, 'colno', '?')}"
        ) from None
    if not isinstance(document, dict):
        raise FleetConfigError("fleet config must be a JSON object")
    return cast("dict[str, object]", document)


def _require_fields(
    document: dict[str, object],
    *,
    allowed: frozenset[str],
    required: frozenset[str],
    label: str,
) -> None:
    """Reject unknown and missing fields without rendering their values."""
    unknown = set(document) - allowed
    secret_fields = unknown & _INLINE_SECRET_FIELDS
    if secret_fields:
        names = ", ".join(sorted(secret_fields))
        raise FleetConfigError(f"{label} contains forbidden inline secret fields: {names}")
    if unknown:
        raise FleetConfigError(f"{label} has unknown fields: {', '.join(sorted(unknown))}")
    missing = required - set(document)
    if missing:
        raise FleetConfigError(f"{label} is missing fields: {', '.join(sorted(missing))}")


def _nonempty_string(value: object, label: str) -> str:
    """Return one exact non-empty string without echoing bad input."""
    if not isinstance(value, str) or not value.strip():
        raise FleetConfigError(f"{label} must be a non-empty string")
    return value.strip()


def _positive_int(value: object, label: str, *, maximum: int | None = None) -> int:
    """Return one exact positive integer within an optional ceiling."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise FleetConfigError(f"{label} must be a positive integer")
    if maximum is not None and value > maximum:
        raise FleetConfigError(f"{label} must not exceed {maximum}")
    return value


def _positive_float(value: object, label: str) -> float:
    """Return one positive finite numeric value without string coercion."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise FleetConfigError(f"{label} must be a positive finite number")
    return float(value)


def _websocket_uri(value: object, label: str) -> str:
    """Return one absolute ``ws://`` or ``wss://`` URI without credentials, query or fragment."""
    uri = _nonempty_string(value, label)
    try:
        parsed_uri = urlsplit(uri)
        hostname = parsed_uri.hostname
        _port = parsed_uri.port
    except ValueError:
        raise FleetConfigError(f"{label} is malformed") from None
    if (
        parsed_uri.scheme not in {"ws", "wss"}
        or hostname is None
        or parsed_uri.username is not None
        or parsed_uri.password is not None
        or bool(parsed_uri.query)
        or bool(parsed_uri.fragment)
    ):
        raise FleetConfigError(
            f"{label} must be absolute ws:// or wss:// without userinfo, query, or fragment"
        )
    return uri


def require_secure_local_hub_uri(uri: str, label: str = "local_hub uri") -> None:
    """Refuse a plaintext ``ws://`` local hub that is not on this machine's loopback.

    The import session sends the hub token and the attachment bytes over this
    connection. Message signatures authenticate frames but encrypt nothing, so
    outside loopback only ``wss://`` (verified against the system trust store)
    is accepted, the rule Core applies to attachment sources.

    Parameters
    ----------
    uri : str
        An absolute ``ws://`` or ``wss://`` URI.
    label : str, default="local_hub uri"
        Names the setting in the refusal.

    Raises
    ------
    FleetConfigError
        For ``ws://`` with a host other than ``localhost`` or a loopback address.
    """
    parsed = urlsplit(uri)
    if parsed.scheme == "wss":
        return
    host = parsed.hostname or ""
    if host == "localhost":
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise FleetConfigError(
        f"{label} must use wss:// outside loopback; ws:// would send the hub token "
        "and the attachment bytes in plaintext"
    )


def _resolve_path(value: object, label: str, *, base: Path) -> Path:
    """Resolve one non-empty path relative to the configuration directory."""
    configured = Path(_nonempty_string(value, label)).expanduser()
    return configured if configured.is_absolute() else base / configured


def _resolve_credential_file(
    value: object,
    label: str,
    *,
    base: Path,
    credentials_directory: Path | None,
) -> Path:
    """Resolve an ordinary path or a systemd ``credential:NAME`` reference."""
    configured = _nonempty_string(value, label)
    if not configured.startswith("credential:"):
        return _resolve_path(configured, label, base=base)
    credential_name = configured.removeprefix("credential:")
    if (
        not credential_name
        or credential_name in {".", ".."}
        or Path(credential_name).name != credential_name
    ):
        raise FleetConfigError(f"{label} credential reference must contain one filename")
    runtime_directory = credentials_directory
    if runtime_directory is None:
        environment_path = os.environ.get("CREDENTIALS_DIRECTORY")
        runtime_directory = Path(environment_path) if environment_path else None
    if runtime_directory is None:
        raise FleetConfigError(
            f"{label} uses a systemd credential but CREDENTIALS_DIRECTORY is unavailable"
        )
    return runtime_directory / credential_name


def _parse_scheduler(value: object) -> SchedulerConfig:
    """Parse the exact bounded-scheduler object."""
    if not isinstance(value, dict):
        raise FleetConfigError("scheduler must be an object")
    scheduler = cast("dict[str, object]", value)
    _require_fields(
        scheduler,
        allowed=_SCHEDULER_FIELDS,
        required=_SCHEDULER_FIELDS,
        label="scheduler",
    )
    return SchedulerConfig(
        max_concurrency=_positive_int(scheduler["max_concurrency"], "max_concurrency"),
        max_pages=_positive_int(scheduler["max_pages"], "max_pages"),
        max_events=_positive_int(scheduler["max_events"], "max_events"),
        max_peer_seconds=_positive_float(scheduler["max_peer_seconds"], "max_peer_seconds"),
    )


def _parse_journal(value: object) -> JournalPolicy:
    """Parse optional immutable-segment rotation limits."""
    if not isinstance(value, dict):
        raise FleetConfigError("journal must be an object")
    journal = cast("dict[str, object]", value)
    _require_fields(
        journal,
        allowed=_JOURNAL_FIELDS,
        required=_JOURNAL_FIELDS,
        label="journal",
    )
    return JournalPolicy(
        segment_max_bytes=_positive_int(
            journal["segment_max_bytes"],
            "segment_max_bytes",
            maximum=MAX_SEGMENT_MAX_BYTES,
        ),
        segment_max_events=_positive_int(journal["segment_max_events"], "segment_max_events"),
    )


def _parse_trust(
    value: object,
    *,
    peer_id: str,
    base: Path,
) -> tuple[Path, Path]:
    """Parse paired per-peer trust references."""
    if not isinstance(value, dict):
        raise FleetConfigError(f"peer {peer_id!r} trust must be an object")
    trust = cast("dict[str, object]", value)
    _require_fields(
        trust,
        allowed=_TRUST_FIELDS,
        required=_TRUST_FIELDS,
        label=f"peer {peer_id!r} trust",
    )
    return (
        _resolve_path(trust["config"], f"peer {peer_id!r} trust config", base=base),
        _resolve_path(
            trust["federation_store"],
            f"peer {peer_id!r} federation_store",
            base=base,
        ),
    )


def _parse_health(
    value: object,
    *,
    peer_id: str,
    base: Path,
    credentials_directory: Path | None,
) -> HealthProbeConfig:
    """Parse one optional per-peer health probe."""
    if not isinstance(value, dict):
        raise FleetConfigError(f"peer {peer_id!r} health must be an object")
    health = cast("dict[str, object]", value)
    _require_fields(
        health,
        allowed=_HEALTH_FIELDS,
        required=frozenset(),
        label=f"peer {peer_id!r} health",
    )
    token_file = None
    if "token_file" in health:
        token_file = _resolve_credential_file(
            health["token_file"],
            f"peer {peer_id!r} health token_file",
            base=base,
            credentials_directory=credentials_directory,
        )
    return HealthProbeConfig(token_file=token_file)


def _parse_identity(
    value: object,
    *,
    base: Path,
    credentials_directory: Path | None,
    label: str = "identity",
) -> IdentityKeyConfig:
    """Parse one exact identity-key object; ``label`` names it in every error."""
    if not isinstance(value, dict):
        raise FleetConfigError(f"{label} must be an object")
    identity = cast("dict[str, object]", value)
    _require_fields(
        identity,
        allowed=_IDENTITY_FIELDS,
        required=_IDENTITY_FIELDS,
        label=label,
    )
    return IdentityKeyConfig(
        key_file=_resolve_credential_file(
            identity["key_file"],
            f"{label} key_file",
            base=base,
            credentials_directory=credentials_directory,
        ),
        key_id=_nonempty_string(identity["key_id"], f"{label} key_id"),
    )


def _parse_local_hub(
    value: object,
    *,
    base: Path,
    credentials_directory: Path | None,
) -> LocalHubConfig:
    """Parse the exact local-hub object used to commit fetched attachments."""
    if not isinstance(value, dict):
        raise FleetConfigError("local_hub must be an object")
    local = cast("dict[str, object]", value)
    _require_fields(
        local,
        allowed=_LOCAL_HUB_FIELDS,
        required=_REQUIRED_LOCAL_HUB_FIELDS,
        label="local_hub",
    )
    agent = _nonempty_string(local["agent"], "local_hub agent")
    if _AGENT_NAME_PATTERN.fullmatch(agent) is None:
        raise FleetConfigError(
            "local_hub agent must match [A-Za-z0-9][A-Za-z0-9._-]* with at most 64 characters"
        )
    uri = _websocket_uri(local["uri"], "local_hub uri")
    require_secure_local_hub_uri(uri)
    return LocalHubConfig(
        uri=uri,
        agent=agent,
        message_auth_key_file=_resolve_credential_file(
            local["message_auth_key_file"],
            "local_hub message_auth_key_file",
            base=base,
            credentials_directory=credentials_directory,
        ),
        token_file=(
            _resolve_credential_file(
                local["token_file"],
                "local_hub token_file",
                base=base,
                credentials_directory=credentials_directory,
            )
            if "token_file" in local
            else None
        ),
        identity=(
            _parse_identity(
                local["identity"],
                base=base,
                credentials_directory=credentials_directory,
                label="local_hub identity",
            )
            if "identity" in local
            else None
        ),
    )


def _parse_pool_links(value: object, *, peer_ids: frozenset[str]) -> tuple[PoolLinkConfig, ...]:
    """Parse the operator's alias-to-pool links; each (peer, alias) appears once."""
    if not isinstance(value, list):
        raise FleetConfigError("pool_links must be a list")
    links: list[PoolLinkConfig] = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(value):
        label = f"pool_links entry {index}"
        if not isinstance(item, dict):
            raise FleetConfigError(f"{label} must be an object")
        entry = cast("dict[str, object]", item)
        _require_fields(entry, allowed=_POOL_LINK_FIELDS, required=_POOL_LINK_FIELDS, label=label)
        peer_id = _nonempty_string(entry["peer"], f"{label} peer")
        if peer_id not in peer_ids:
            raise FleetConfigError(f"{label} names peer {peer_id!r}, which is not configured")
        alias = _nonempty_string(entry["alias"], f"{label} alias")
        if _POOL_ALIAS_PATTERN.fullmatch(alias) is None:
            raise FleetConfigError(
                f"{label} alias must match [A-Za-z0-9._-] with 1 to 64 characters"
            )
        pool_id = _nonempty_string(entry["pool"], f"{label} pool")
        if _POOL_ID_PATTERN.fullmatch(pool_id) is None:
            raise FleetConfigError(
                f"{label} pool must match [A-Za-z0-9._:/@-] with 1 to 128 characters"
            )
        if (peer_id, alias) in seen:
            raise FleetConfigError(f"{label} repeats peer {peer_id!r} alias {alias!r}")
        seen.add((peer_id, alias))
        links.append(PoolLinkConfig(peer_id=peer_id, alias=alias, pool_id=pool_id))
    return tuple(links)


def _parse_spend(value: object, *, base: Path) -> SpendConfig:
    """Parse the spend section; enabling spend needs at least one pinned revocation key."""
    if not isinstance(value, dict):
        raise FleetConfigError("spend must be an object")
    spend = cast("dict[str, object]", value)
    _require_fields(spend, allowed=_SPEND_FIELDS, required=_SPEND_FIELDS, label="spend")
    try:
        keys = revocation_keys(spend["revocation_keys"])
    except RevocationKeyError as exc:
        raise FleetConfigError(f"spend {exc}") from None
    return SpendConfig(
        revocation_store=_resolve_path(
            spend["revocation_store"], "spend revocation_store", base=base
        ),
        revocation_keys=keys,
    )


def _config_version(document: dict[str, object]) -> int:
    """Return a supported schema version; only the current version may enable spend."""
    version = document["version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version not in SUPPORTED_FLEET_CONFIG_VERSIONS
    ):
        raise FleetConfigError("unsupported fleet config version")
    if "spend" in document and version != FLEET_CONFIG_VERSION:
        raise FleetConfigError(f"spend needs fleet config version {FLEET_CONFIG_VERSION}")
    return version


def _parse_peer(
    value: object,
    *,
    index: int,
    base: Path,
    credentials_directory: Path | None,
) -> PeerConfig:
    """Parse one strict peer entry."""
    if not isinstance(value, dict):
        raise FleetConfigError(f"peer entry {index} must be an object")
    peer = cast("dict[str, object]", value)
    _require_fields(
        peer,
        allowed=_PEER_FIELDS,
        required=_REQUIRED_PEER_FIELDS,
        label=f"peer entry {index}",
    )
    peer_id = _nonempty_string(peer["id"], f"peer entry {index} id")
    if PEER_ID_PATTERN.fullmatch(peer_id) is None:
        raise FleetConfigError(
            f"peer entry {index} id must match [A-Za-z0-9][A-Za-z0-9._-]* "
            "with at most 128 characters"
        )
    uri = _websocket_uri(peer["uri"], f"peer {peer_id!r} uri")
    token_file = None
    if "token_file" in peer:
        token_file = _resolve_credential_file(
            peer["token_file"],
            f"peer {peer_id!r} token_file",
            base=base,
            credentials_directory=credentials_directory,
        )
    has_client_certificate = "client_certificate_file" in peer
    has_client_key = "client_key_file" in peer
    if has_client_certificate != has_client_key:
        raise FleetConfigError(
            f"peer {peer_id!r} client_certificate_file and client_key_file must be used together"
        )
    client_certificate_file = None
    client_key_file = None
    if has_client_certificate:
        client_certificate_file = _resolve_credential_file(
            peer["client_certificate_file"],
            f"peer {peer_id!r} client_certificate_file",
            base=base,
            credentials_directory=credentials_directory,
        )
        client_key_file = _resolve_credential_file(
            peer["client_key_file"],
            f"peer {peer_id!r} client_key_file",
            base=base,
            credentials_directory=credentials_directory,
        )
    trust_config = None
    federation_store = None
    if "trust" in peer:
        trust_config, federation_store = _parse_trust(peer["trust"], peer_id=peer_id, base=base)
    if client_certificate_file is not None and trust_config is None:
        raise FleetConfigError(
            f"peer {peer_id!r} client identity requires pinned trust configuration"
        )
    return PeerConfig(
        peer_id=peer_id,
        uri=uri,
        token_file=token_file,
        client_certificate_file=client_certificate_file,
        client_key_file=client_key_file,
        interval=_positive_float(peer["interval"], f"peer {peer_id!r} interval"),
        limit=_positive_int(peer["limit"], f"peer {peer_id!r} limit", maximum=10_000),
        trust_config=trust_config,
        federation_store=federation_store,
        health=(
            None
            if "health" not in peer
            else _parse_health(
                peer["health"],
                peer_id=peer_id,
                base=base,
                credentials_directory=credentials_directory,
            )
        ),
    )


def parse_fleet_config(
    raw: bytes,
    path: Path,
    *,
    credentials_directory: Path | None = None,
) -> FleetConfig:
    """Parse one version-2 or version-3 Fleet runtime configuration.

    Parameters
    ----------
    raw : bytes
        Exact UTF-8 JSON document.
    path : Path
        Source path used to resolve relative references.
    credentials_directory : Path | None, default=None
        Optional systemd credential directory override for validation/tests.

    Returns
    -------
    FleetConfig
        Fully validated immutable configuration.

    Raises
    ------
    FleetConfigError
        If any schema, type, value, duplicate-id, path-reference, or inline
        secret rule is violated.
    """
    document = _parse_json(raw)
    _require_fields(
        document,
        allowed=_TOP_LEVEL_FIELDS,
        required=_REQUIRED_TOP_LEVEL_FIELDS,
        label="fleet config",
    )
    version = _config_version(document)
    raw_peers = document["peers"]
    if not isinstance(raw_peers, list) or not raw_peers:
        raise FleetConfigError("peers must be a non-empty list")
    base = path.parent
    peers = tuple(
        _parse_peer(
            value,
            index=index,
            base=base,
            credentials_directory=credentials_directory,
        )
        for index, value in enumerate(raw_peers)
    )
    seen: set[str] = set()
    duplicates: set[str] = set()
    for peer in peers:
        if peer.peer_id in seen:
            duplicates.add(peer.peer_id)
        seen.add(peer.peer_id)
    if duplicates:
        raise FleetConfigError(f"duplicate peer ids: {', '.join(sorted(duplicates))}")
    return FleetConfig(
        path=path,
        local_id=_nonempty_string(document["local_id"], "local_id"),
        state_dir=_resolve_path(document["state_dir"], "state_dir", base=base),
        licence_file=_resolve_credential_file(
            document["licence_file"],
            "licence_file",
            base=base,
            credentials_directory=credentials_directory,
        ),
        licence_trust_store=_resolve_path(
            document["licence_trust_store"],
            "licence_trust_store",
            base=base,
        ),
        scheduler=_parse_scheduler(document["scheduler"]),
        journal=_parse_journal(document["journal"]) if "journal" in document else JournalPolicy(),
        peers=peers,
        identity=(
            _parse_identity(
                document["identity"],
                base=base,
                credentials_directory=credentials_directory,
            )
            if "identity" in document
            else None
        ),
        local_hub=(
            _parse_local_hub(
                document["local_hub"],
                base=base,
                credentials_directory=credentials_directory,
            )
            if "local_hub" in document
            else None
        ),
        pool_links=(
            _parse_pool_links(document["pool_links"], peer_ids=frozenset(seen))
            if "pool_links" in document
            else ()
        ),
        spend=_parse_spend(document["spend"], base=base) if "spend" in document else None,
        version=version,
    )


def load_fleet_config(
    path: str | Path,
    *,
    credentials_directory: str | Path | None = None,
) -> FleetConfig:
    """Read and parse one Fleet configuration from disk.

    Parameters
    ----------
    path : str | Path
        Versioned JSON document.
    credentials_directory : str | Path | None, default=None
        Optional systemd credential-directory override.

    Returns
    -------
    FleetConfig
        Fully validated immutable configuration.

    Raises
    ------
    FleetConfigError
        If the file is unavailable or invalid.
    """
    config_path = Path(path).expanduser()
    try:
        raw = read_regular_file_nofollow(config_path, label="fleet config")
    except UnsafeInputFileError as exc:
        raise FleetConfigError(str(exc)) from None
    credential_path = (
        Path(credentials_directory).expanduser() if credentials_directory is not None else None
    )
    return parse_fleet_config(raw, config_path, credentials_directory=credential_path)
