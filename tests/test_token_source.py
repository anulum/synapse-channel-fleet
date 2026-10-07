# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — token-source safety tests
"""Prove owner-only reads, live rotation, bounds, and redaction."""

import os
import stat
from pathlib import Path
from typing import cast

import pytest

from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.token_source import (
    MAX_TOKEN_BYTES,
    RedactedPeerError,
    StaticTokenSource,
    TokenFileSource,
    TokenSourceError,
    no_token_material,
    redact_secret,
    redacted_peer_error,
)


def _token_file(tmp_path: Path, value: str = "token-one\n", mode: int = 0o600) -> Path:
    """Create a real POSIX token file with the requested admission mode."""
    path = tmp_path / "peer.token"
    path.write_text(value, encoding="utf-8")
    path.chmod(mode)
    return path


def test_static_and_open_material_hide_values_from_representations() -> None:
    """Hide the retained inline credential and distinguish unauthenticated material."""
    source = StaticTokenSource("inline-secret")
    material = source.read()

    assert material.value == "inline-secret"
    assert "inline-secret" not in repr(source)
    assert "inline-secret" not in repr(material)
    assert material.fingerprint != no_token_material().fingerprint
    assert no_token_material().value is None


def test_peer_link_hides_inline_and_file_sources_and_forbids_both(tmp_path: Path) -> None:
    """Reject ambiguous credential sources without exposing their values."""
    inline = PeerLink(peer_id="hub-b", uri="ws://peer:8876", token="INLINE-SECRET")
    source = TokenFileSource(tmp_path / "peer.token", "hub-b")
    file_backed = PeerLink(peer_id="hub-b", uri="ws://peer:8876", token_source=source)

    assert "INLINE-SECRET" not in repr(inline)
    assert "peer.token" not in repr(file_backed)
    with pytest.raises(ValueError, match="mutually exclusive"):
        PeerLink(
            peer_id="hub-b",
            uri="ws://peer:8876",
            token="secret",
            token_source=source,
        )
    with pytest.raises(ValueError, match="non-empty string"):
        PeerLink(peer_id="hub-b", uri="ws://peer:8876", token="")


@pytest.mark.parametrize("value", ["", None, 7])
def test_static_source_rejects_empty_or_non_string_values(value: object) -> None:
    """Validate malformed values at the public constructor boundary."""
    with pytest.raises(ValueError, match="non-empty string"):
        StaticTokenSource(cast(str, value))


@pytest.mark.parametrize("mode", [0o400, 0o600])
def test_file_source_accepts_only_owner_read_modes_and_tracks_rotation(
    tmp_path: Path, mode: int
) -> None:
    """Revalidate owner modes and refresh the fingerprint after a real file rotation."""
    path = _token_file(tmp_path, mode=mode)
    source = TokenFileSource(path=path, peer_id="hub-b")

    first = source.read()
    path.chmod(0o600)
    path.write_text("token-two\r\n", encoding="utf-8")
    path.chmod(mode)
    second = source.read()

    assert first.value == "token-one"
    assert second.value == "token-two"
    assert first.fingerprint != second.fingerprint
    assert "token-one" not in repr(first)
    assert "token-two" not in repr(second)


@pytest.mark.parametrize("mode", [0o000, 0o200, 0o440, 0o640, 0o700, 0o644])
def test_unsafe_token_file_modes_fail_without_reading_content(tmp_path: Path, mode: int) -> None:
    """Refuse group, world and non-readable credential modes without content diagnostics."""
    secret = "MODE-MUST-NOT-LEAK"
    source = TokenFileSource(_token_file(tmp_path, secret, mode), "hub-b")

    with pytest.raises(TokenSourceError) as failure:
        source.read()

    assert "0400 or 0600" in str(failure.value) or "unavailable" in str(failure.value)
    assert secret not in str(failure.value)


def test_missing_symlink_and_directory_sources_fail_safely(tmp_path: Path) -> None:
    """Refuse unavailable paths, symbolic links and non-regular token sources."""
    missing = TokenFileSource(tmp_path / "missing", "hub-b")
    with pytest.raises(TokenSourceError, match="unavailable"):
        missing.read()

    target = _token_file(tmp_path)
    symlink = tmp_path / "link.token"
    symlink.symlink_to(target)
    with pytest.raises(TokenSourceError, match="unavailable"):
        TokenFileSource(symlink, "hub-b").read()

    directory = tmp_path / "token-directory"
    directory.mkdir(mode=0o700)
    with pytest.raises(TokenSourceError, match="regular file"):
        TokenFileSource(directory, "hub-b").read()


def test_oversized_token_file_is_refused_before_content_decode(tmp_path: Path) -> None:
    """Enforce the byte ceiling before decoding a real token file."""
    path = tmp_path / "large.token"
    path.write_bytes(b"x" * (MAX_TOKEN_BYTES + 1))
    path.chmod(0o600)

    with pytest.raises(TokenSourceError, match="exceeds"):
        TokenFileSource(path, "hub-b").read()


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"", "empty"),
        (b"\n", "empty"),
        (b"\xff", "UTF-8"),
        (b"first\nsecond", "control characters"),
        (b"token\x00suffix", "control characters"),
        (b"token\x7fsuffix", "control characters"),
    ],
)
def test_malformed_token_contents_fail_without_echoing_content(
    tmp_path: Path, raw: bytes, match: str
) -> None:
    """Reject empty, malformed UTF-8 and embedded controls without reflecting content."""
    path = tmp_path / "bad.token"
    path.write_bytes(raw)
    path.chmod(0o600)

    with pytest.raises(TokenSourceError, match=match) as failure:
        TokenFileSource(path, "hub-b").read()

    decoded = raw.decode("utf-8", errors="ignore")
    if decoded:
        assert decoded not in str(failure.value)


def test_read_oserror_is_bounded_and_file_descriptor_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep injected read faults caller-safe and close the actual file descriptor."""
    path = _token_file(tmp_path)
    real_close = os.close
    closed: list[int] = []

    def failed_read(_descriptor: int, _size: int) -> bytes:
        """Inject a low-level I/O fault into the public reader path."""
        raise OSError("PRIVATE_READ_FAULT")

    def tracked_close(descriptor: int) -> None:
        """Observe regular-file closure separately from traversal-directory handles."""
        if stat.S_ISREG(os.fstat(descriptor).st_mode):
            closed.append(descriptor)
        real_close(descriptor)

    monkeypatch.setattr(os, "read", failed_read)
    monkeypatch.setattr(os, "close", tracked_close)

    with pytest.raises(TokenSourceError, match="could not be read") as failure:
        TokenFileSource(path, "hub-b").read()
    assert len(closed) == 1
    assert "PRIVATE_READ_FAULT" not in str(failure.value)


def test_growth_after_fstat_is_still_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bound content that grows beyond the size observed on the actual descriptor."""
    path = _token_file(tmp_path)
    real_fstat = os.fstat

    def stale_size(descriptor: int) -> os.stat_result:
        """Retain genuine metadata while the injected read grows past the limit."""
        metadata = real_fstat(descriptor)
        return metadata

    monkeypatch.setattr(os, "fstat", stale_size)
    monkeypatch.setattr(os, "read", lambda _descriptor, _size: b"x" * (MAX_TOKEN_BYTES + 1))

    with pytest.raises(TokenSourceError, match="exceeds"):
        TokenFileSource(path, "hub-b").read()


def test_descriptor_close_fault_keeps_token_diagnostics_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Close the real token descriptor before mapping a disposal fault to a fixed refusal."""
    path = _token_file(tmp_path)
    real_close = os.close

    def failed_close(descriptor: int) -> None:
        """Raise a diagnostic-bearing disposal fault after the regular file is closed."""
        regular = stat.S_ISREG(os.fstat(descriptor).st_mode)
        real_close(descriptor)
        if regular:
            raise OSError("PRIVATE_CLOSE_FAULT")

    monkeypatch.setattr(os, "close", failed_close)
    with pytest.raises(TokenSourceError) as failure:
        TokenFileSource(path, "hub-b").read()
    assert str(failure.value) == "token file for peer 'hub-b' could not be read"


def test_redaction_removes_plain_repr_and_json_forms() -> None:
    """Remove exact plain and encoded credential representations."""
    secret = 'tok"en'
    text = f'plain={secret} repr={secret!r} json="tok\\"en"'
    redacted = redact_secret(text, secret)

    assert secret not in redacted
    assert 'tok\\"en' not in redacted
    assert "<redacted>" in redacted
    assert redact_secret("safe", None) == "safe"
    assert redact_secret("safe", "") == "safe"


def test_peer_errors_drop_chains_whenever_a_secret_was_in_scope() -> None:
    """Drop credential-bearing chains and preserve open-peer exception identity."""
    safe = ConnectionError("peer unavailable")
    assert redacted_peer_error(safe, None) is safe

    wrapped_safe = redacted_peer_error(safe, "credential")
    assert isinstance(wrapped_safe, RedactedPeerError)
    assert str(wrapped_safe) == "ConnectionError: peer unavailable"

    unsafe = RuntimeError("peer reflected credential=TOP-SECRET")
    result = redacted_peer_error(unsafe, "TOP-SECRET")
    assert isinstance(result, RedactedPeerError)
    assert "TOP-SECRET" not in str(result)
    assert "<redacted>" in str(result)
