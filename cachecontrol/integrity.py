# SPDX-FileCopyrightText: 2025 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Authenticated integrity envelopes for :class:`SeparateBodyFileCache`.

When a ``SeparateBodyFileCache`` is constructed with a 32-byte
``integrity_key``, every cache entry is wrapped in an HMAC-SHA256
envelope.  The authenticator covers everything that defines a cache hit:

* the cache key (the normalized request URL), so an entry cannot be moved
  to another key;
* the serialized response metadata -- status code, response headers and
  the stored ``Vary`` request-header selection;
* the raw body bytes as stored on disk, i.e. before HTTP content decoding
  such as gzip decompression.

Entries that predate the feature, entries written without the same key,
and entries whose metadata or body have been modified outside the
library all fail verification and are treated as cache misses.

The envelope is stored together with the serialized metadata in the
metadata file (``<cache-key-hash>``); the body stays in the separate
``<cache-key-hash>.body`` file.  Writes replace the body first and the
envelope last via atomic ``os.replace`` calls, so concurrent readers can
only observe a complete previous version, a complete new version, or a
verification failure.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import IO, NamedTuple, Protocol, Union

#: The only accepted length (in bytes) for ``integrity_key``.
INTEGRITY_KEY_SIZE = 32

#: Magic prefix marking an integrity envelope.
ENVELOPE_MAGIC = b"cachecontrol-integrity-v1\n"

#: HMAC-SHA256 produces a 32-byte tag.
TAG_SIZE = hashlib.sha256().digest_size

_ENVELOPE_PREFIX_SIZE = len(ENVELOPE_MAGIC) + TAG_SIZE

#: How much of a body file is hashed at a time, keeping memory use fixed.
_HASH_CHUNK_SIZE = 64 * 1024

_DOMAIN_SEPARATOR = b"cachecontrol.integrity/v1"

BodyLike = Union[bytes, bytearray, memoryview, IO[bytes]]


class VerifiedEntry(NamedTuple):
    """A successfully authenticated cache entry.

    ``metadata`` is the original serialized ``cc=4,...`` metadata and
    ``body`` is an open binary file object positioned at its beginning.
    The caller takes ownership of ``body`` (it is handed to the urllib3
    response and closed once the response is consumed).  ``tag`` is the
    32-byte authenticator and identifies the exact verified version.
    """

    metadata: bytes
    body: IO[bytes]
    tag: bytes


class IntegrityProtectedCache(Protocol):
    """Structural interface implemented by an integrity-enabled cache."""

    def load_entry(self, key: str) -> VerifiedEntry | None: ...

    def store_entry(
        self,
        key: str,
        metadata: bytes,
        body: bytes | None = ...,
        body_file: IO[bytes] | None = ...,
    ) -> None: ...


def validate_integrity_key(integrity_key: object) -> bytes | None:
    """Validate the ``integrity_key`` constructor argument.

    ``None`` disables integrity protection.  A ``bytes`` instance of
    exactly :data:`INTEGRITY_KEY_SIZE` bytes enables it.  Every other
    non-``None`` value raises :class:`ValueError`.
    """
    if integrity_key is None:
        return None
    if isinstance(integrity_key, bytes) and len(integrity_key) == INTEGRITY_KEY_SIZE:
        return integrity_key
    raise ValueError(
        f"integrity_key must be None or exactly {INTEGRITY_KEY_SIZE} bytes of "
        f"bytes (generate one with ``secrets.token_bytes({INTEGRITY_KEY_SIZE})``); "
        f"got {type(integrity_key).__name__}"
    )


def _new_mac(key: bytes, cache_key: str, metadata: bytes) -> hmac.HMAC:
    mac = hmac.new(key, _DOMAIN_SEPARATOR, hashlib.sha256)
    _update_field(mac, cache_key.encode("utf-8"))
    _update_field(mac, metadata)
    return mac


def _update_field(mac: hmac.HMAC, data: bytes) -> None:
    # Length-prefix every field so the framing is unambiguous.
    mac.update(len(data).to_bytes(8, "big"))
    mac.update(data)


def _update_body(mac: hmac.HMAC, body: object) -> None:
    if hasattr(body, "read"):
        while True:
            chunk = body.read(_HASH_CHUNK_SIZE)
            if not chunk:
                break
            mac.update(chunk)
    else:
        # bytes, bytearray or memoryview are all accepted by HMAC.update.
        mac.update(body)  # type: ignore[arg-type]


def compute_tag(
    key: bytes,
    cache_key: str,
    metadata: bytes,
    body: BodyLike,
) -> bytes:
    """Compute the authenticator for ``(cache_key, metadata, body)``."""
    mac = _new_mac(key, cache_key, metadata)
    _update_body(mac, body)
    return mac.digest()


def build_envelope(
    key: bytes,
    cache_key: str,
    metadata: bytes,
    body: BodyLike,
) -> bytes:
    """Return ``MAGIC + tag + metadata`` for a complete entry."""
    tag = compute_tag(key, cache_key, metadata, body)
    return ENVELOPE_MAGIC + tag + metadata


def parse_envelope(envelope: bytes) -> tuple[bytes, bytes] | None:
    """Split an envelope into ``(tag, metadata)``.

    Return ``None`` when the bytes do not look like an integrity envelope
    (e.g. a legacy unauthenticated cache entry).
    """
    if len(envelope) < _ENVELOPE_PREFIX_SIZE:
        return None
    if not envelope.startswith(ENVELOPE_MAGIC):
        return None
    tag_start = len(ENVELOPE_MAGIC)
    tag = envelope[tag_start:_ENVELOPE_PREFIX_SIZE]
    metadata = envelope[_ENVELOPE_PREFIX_SIZE:]
    return tag, metadata


def verify_envelope(
    key: bytes,
    cache_key: str,
    envelope: bytes,
    body_file: IO[bytes],
) -> tuple[bytes, bytes] | None:
    """Verify an envelope against the open body file.

    On success return ``(tag, metadata)``; on any failure return ``None``.
    The body file is read from its current position; callers are
    responsible for seeking it back to the start afterwards.
    """
    parsed = parse_envelope(envelope)
    if parsed is None:
        return None
    expected_tag, metadata = parsed

    mac = _new_mac(key, cache_key, metadata)
    try:
        while True:
            chunk = body_file.read(_HASH_CHUNK_SIZE)
            if not chunk:
                break
            mac.update(chunk)
    except OSError:
        return None

    if not hmac.compare_digest(expected_tag, mac.digest()):
        return None
    return expected_tag, metadata
