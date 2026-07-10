# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owner-only just-in-time peer token sources
"""Read peer bearer tokens without placing their values in process arguments."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

MAX_TOKEN_BYTES = 65_536
"""Maximum accepted peer-token file size."""


class TokenSourceError(RuntimeError):
    """A peer token source is missing, unsafe, unreadable, or malformed."""


class RedactedPeerError(RuntimeError):
    """A peer operation failed after reflected credential text was removed."""


@dataclass(frozen=True)
class TokenMaterial:
    """One token value and its non-reversible refresh fingerprint.

    Parameters
    ----------
    value : str | None
        Bearer token, hidden from the representation.
    fingerprint : bytes
        SHA-256 refresh identity used only for equality comparisons.
    """

    value: str | None = field(repr=False)
    fingerprint: bytes


class TokenSource(Protocol):
    """Synchronous just-in-time token provider used before each peer poll."""

    def read(self) -> TokenMaterial:
        """Return the current token material or raise safely."""


def _fingerprint(value: str | None) -> bytes:
    """Return a domain-separated SHA-256 token fingerprint."""
    payload = b"\x00" if value is None else b"\x01" + value.encode("utf-8")
    return hashlib.sha256(payload).digest()


def no_token_material() -> TokenMaterial:
    """Return stable material for an unauthenticated peer.

    Returns
    -------
    TokenMaterial
        A hidden ``None`` value and stable fingerprint.
    """
    return TokenMaterial(value=None, fingerprint=_fingerprint(None))


@dataclass(frozen=True)
class StaticTokenSource:
    """Compatibility source for the deprecated inline ``--token`` flag.

    Parameters
    ----------
    value : str
        Non-empty inline token, excluded from dataclass representations.

    Raises
    ------
    ValueError
        If the value is not a non-empty string.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        """Reject empty or non-string compatibility tokens."""
        if not isinstance(self.value, str) or not self.value:
            raise ValueError("inline token must be a non-empty string")

    def read(self) -> TokenMaterial:
        """Return the retained compatibility token.

        Returns
        -------
        TokenMaterial
            Hidden token value and refresh fingerprint.
        """
        return TokenMaterial(value=self.value, fingerprint=_fingerprint(self.value))


@dataclass(frozen=True)
class TokenFileSource:
    """Read and revalidate one owner-only regular file on every poll.

    Parameters
    ----------
    path : Path
        Token file resolved from the versioned fleet configuration.
    peer_id : str
        Bounded diagnostic label; token contents never enter diagnostics.
    """

    path: Path
    peer_id: str

    def _read_bytes(self) -> bytes:
        """Open without following the final symlink and read a bounded value."""
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise TokenSourceError(
                f"token file for peer {self.peer_id!r} is unavailable: {reason}"
            ) from None
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise TokenSourceError(
                    f"token file for peer {self.peer_id!r} must be a regular file"
                )
            permissions = stat.S_IMODE(metadata.st_mode)
            if permissions not in {0o400, 0o600}:
                raise TokenSourceError(
                    f"token file for peer {self.peer_id!r} must use mode 0400 or 0600, "
                    f"not {permissions:04o}"
                )
            if metadata.st_size > MAX_TOKEN_BYTES:
                raise TokenSourceError(
                    f"token file for peer {self.peer_id!r} exceeds {MAX_TOKEN_BYTES} bytes"
                )
            chunks: list[bytes] = []
            total = 0
            while total <= MAX_TOKEN_BYTES:
                chunk = os.read(descriptor, MAX_TOKEN_BYTES + 1 - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise TokenSourceError(
                f"token file for peer {self.peer_id!r} could not be read: {reason}"
            ) from None
        finally:
            os.close(descriptor)
        if len(raw) > MAX_TOKEN_BYTES:
            raise TokenSourceError(
                f"token file for peer {self.peer_id!r} exceeds {MAX_TOKEN_BYTES} bytes"
            )
        return raw

    def read(self) -> TokenMaterial:
        """Read, validate, and fingerprint the current token.

        Returns
        -------
        TokenMaterial
            Current hidden token and refresh fingerprint.

        Raises
        ------
        TokenSourceError
            If the file is unsafe, inaccessible, oversized, non-UTF-8, empty,
            or contains control characters.
        """
        raw = self._read_bytes()
        try:
            value = raw.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            raise TokenSourceError(
                f"token file for peer {self.peer_id!r} must contain UTF-8 text"
            ) from None
        if not value:
            raise TokenSourceError(f"token file for peer {self.peer_id!r} is empty")
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise TokenSourceError(
                f"token file for peer {self.peer_id!r} contains control characters"
            )
        return TokenMaterial(value=value, fingerprint=_fingerprint(value))


def redact_secret(text: str, secret: str | None) -> str:
    """Replace exact and represented forms of one secret in diagnostic text.

    Parameters
    ----------
    text : str
        Untrusted exception or log text.
    secret : str | None
        Credential used for the operation.

    Returns
    -------
    str
        Text with every known representation replaced by ``<redacted>``.
    """
    if secret is None:
        return text
    candidates = {secret, repr(secret), json.dumps(secret)}
    redacted = text
    for candidate in sorted(candidates, key=len, reverse=True):
        if candidate:
            redacted = redacted.replace(candidate, "<redacted>")
    return redacted


def redacted_peer_error(exc: Exception, secret: str | None) -> Exception:
    """Drop credential-bearing exception chains and redact their visible text.

    Parameters
    ----------
    exc : Exception
        Peer-operation failure.
    secret : str | None
        Credential used by that operation.

    Returns
    -------
    Exception
        ``exc`` for an open peer, otherwise a cause-free redacted wrapper.
    """
    if secret is None:
        return exc
    message = str(exc)
    safe_message = redact_secret(message, secret)
    return RedactedPeerError(f"{type(exc).__name__}: {safe_message}")
