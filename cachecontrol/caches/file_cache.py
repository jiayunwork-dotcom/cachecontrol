# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from pathlib import Path
from textwrap import dedent
from typing import IO, TYPE_CHECKING

from cachecontrol.cache import BaseCache, SeparateBodyBaseCache
from cachecontrol.controller import CacheController
from cachecontrol.integrity import (
    VerifiedEntry,
    build_envelope,
    parse_envelope,
    validate_integrity_key,
    verify_envelope,
)

if TYPE_CHECKING:
    from datetime import datetime

    from filelock import BaseFileLock

logger = logging.getLogger(__name__)


class _FileCacheMixin:
    """Shared implementation for both FileCache variants."""

    def __init__(
        self,
        directory: str | Path,
        forever: bool = False,
        filemode: int = 0o0600,
        dirmode: int = 0o0700,
        lock_class: type[BaseFileLock] | None = None,
    ) -> None:
        try:
            if lock_class is None:
                from filelock import FileLock

                lock_class = FileLock
        except ImportError:
            notice = dedent(
                """
            NOTE: In order to use the FileCache you must have
            filelock installed. You can install it via pip:
              pip install cachecontrol[filecache]
            """
            )
            raise ImportError(notice)

        self.directory = directory
        self.forever = forever
        self.filemode = filemode
        self.dirmode = dirmode
        self.lock_class = lock_class

    @staticmethod
    def encode(x: str) -> str:
        return hashlib.sha224(x.encode()).hexdigest()

    def _fn(self, name: str) -> str:
        # NOTE: This method should not change as some may depend on it.
        #       See: https://github.com/ionrock/cachecontrol/issues/63
        hashed = self.encode(name)
        parts = list(hashed[:5]) + [hashed]
        return os.path.join(self.directory, *parts)

    def get(self, key: str) -> bytes | None:
        name = self._fn(key)
        try:
            with open(name, "rb") as fh:
                return fh.read()

        except FileNotFoundError:
            return None

    def set(
        self, key: str, value: bytes, expires: int | datetime | None = None
    ) -> None:
        name = self._fn(key)
        self._write(name, value)

    def _write(self, path: str, data: bytes) -> None:
        """
        Safely write the data to the given path.
        """
        # Make sure the directory exists
        dirname = os.path.dirname(path)
        os.makedirs(dirname, self.dirmode, exist_ok=True)

        with self.lock_class(path + ".lock"):
            # Write our actual file
            (fd, name) = tempfile.mkstemp(dir=dirname)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            os.chmod(name, self.filemode)
            os.replace(name, path)

    def _delete(self, key: str, suffix: str) -> None:
        name = self._fn(key) + suffix
        if not self.forever:
            try:
                os.remove(name)
            except FileNotFoundError:
                pass


class FileCache(_FileCacheMixin, BaseCache):
    """
    Traditional FileCache: body is stored in memory, so not suitable for large
    downloads.
    """

    def delete(self, key: str) -> None:
        self._delete(key, "")


class SeparateBodyFileCache(_FileCacheMixin, SeparateBodyBaseCache):
    """
    Memory-efficient FileCache: body is stored in a separate file, reducing
    peak memory usage.

    Pass a 32-byte ``bytes`` value as ``integrity_key`` to enable
    authenticated integrity verification of every entry.  With an enabled
    key, cache hits require a complete entry whose status, headers, Vary
    selection, cache key and raw body bytes are all authenticated with the
    same key.  Entries without an authenticator (including entries written
    by an unprotected cache), tampered entries and entries that fail
    verification are treated as misses.  ``integrity_key=None`` (the
    default) preserves the historical, unverified behaviour.
    """

    def __init__(
        self,
        directory: str | Path,
        integrity_key: bytes | None = None,
        forever: bool = False,
        filemode: int = 0o0600,
        dirmode: int = 0o0700,
        lock_class: type[BaseFileLock] | None = None,
    ) -> None:
        # Validate the key before importing/using filelock so an invalid
        # value always raises ValueError, regardless of the environment.
        self._integrity_key = validate_integrity_key(integrity_key)
        super().__init__(
            directory,
            forever=forever,
            filemode=filemode,
            dirmode=dirmode,
            lock_class=lock_class,
        )

    @property
    def integrity_key(self) -> bytes | None:
        """The HMAC key used for integrity verification, or ``None``."""
        return self._integrity_key

    def get(self, key: str) -> bytes | None:
        if self._integrity_key is None:
            return super().get(key)

        # In integrity mode the public ``get`` API returns the unwrapped
        # serialized metadata of a fully verified entry (and closes the
        # temporary body handle).  CacheControl's load path uses
        # :meth:`load_entry` to keep the verified body handle for streaming.
        entry = self.load_entry(key)
        if entry is None:
            return None
        entry.body.close()
        return entry.metadata

    def set(
        self, key: str, value: bytes, expires: int | datetime | None = None
    ) -> None:
        if self._integrity_key is None:
            super().set(key, value, expires=expires)
            return

        # ``value`` is the serialized metadata.  Seal it against the body
        # currently on disk.  The CacheControl write path normally uses
        # :meth:`store_entry`, which writes the body first and commits the
        # envelope last; this keeps the documented set()/set_body() pair
        # usable as well.
        self._write_metadata_envelope(key, value)

    def get_body(self, key: str) -> IO[bytes] | None:
        name = self._fn(key) + ".body"
        try:
            return open(name, "rb")
        except FileNotFoundError:
            return None

    def set_body(self, key: str, body: bytes) -> None:
        name = self._fn(key) + ".body"
        self._write(name, body)
        if self._integrity_key is not None:
            # Re-seal the existing metadata envelope so a direct
            # set(metadata)/set_body(body) sequence ends up authenticated.
            self._reseal_metadata(key)

    def delete(self, key: str) -> None:
        self._delete(key, "")
        self._delete(key, ".body")

    # ------------------------------------------------------------------
    # Integrity-protected access
    # ------------------------------------------------------------------

    def load_entry(self, key: str) -> VerifiedEntry | None:
        """
        Load and authenticate a complete cache entry.

        Returns a :class:`~cachecontrol.integrity.VerifiedEntry` whose
        ``body`` file object has been used for verification and is
        positioned at the beginning, ready to be read by the HTTP response.
        The caller owns the file handle.  Returns ``None`` when the entry
        is missing, has no integrity envelope, is incomplete, or fails
        verification.
        """
        if self._integrity_key is None:
            return None
        integrity_key = self._integrity_key

        metadata_name = self._fn(key)
        try:
            with open(metadata_name, "rb") as fh:
                envelope = fh.read()
        except FileNotFoundError:
            return None
        except OSError:
            logger.debug("Could not read cache metadata for %r", key, exc_info=True)
            return None

        if parse_envelope(envelope) is None:
            logger.debug(
                "Cache entry for %r has no integrity envelope; treating as miss",
                key,
            )
            return None

        body_name = metadata_name + ".body"
        try:
            body_file = open(body_name, "rb")
        except FileNotFoundError:
            logger.debug("Authenticated cache entry for %r is missing its body", key)
            return None
        except OSError:
            logger.debug("Could not open cache body for %r", key, exc_info=True)
            return None

        verified = verify_envelope(integrity_key, key, envelope, body_file)
        if verified is None:
            body_file.close()
            logger.warning(
                "Integrity verification failed for cache key %r; entry ignored",
                key,
            )
            return None

        tag, metadata = verified
        body_file.seek(0)
        return VerifiedEntry(metadata=metadata, body=body_file, tag=tag)

    def store_entry(
        self,
        key: str,
        metadata: bytes,
        body: bytes | None = None,
        body_file: IO[bytes] | None = None,
    ) -> None:
        """
        Publish a complete entry with a fresh integrity envelope.

        When ``body`` is provided it is written to the separate body file
        first; the authenticated metadata envelope is written last and
        atomically replaces the previous metadata file, making the new
        version the single commit point.  When only ``body_file`` is given
        (a 304 header-only update reusing the already verified, pinned body
        handle) the envelope is sealed over that exact stream and the handle
        is rewound so the response can still read it.  When neither is
        given the body file currently on disk is authenticated together
        with the new metadata.
        """
        if self._integrity_key is None:
            # Unprotected cache: preserve the historical interaction.
            self.set(key, metadata)
            if body is not None:
                self.set_body(key, body)
            return

        integrity_key = self._integrity_key
        metadata_name = self._fn(key)
        body_name = metadata_name + ".body"

        if body is not None:
            # Atomic body replacement first.
            self._write(body_name, body)
            envelope = build_envelope(integrity_key, key, metadata, body)
        elif body_file is not None:
            # Seal over the exact verified bytes the returned response will
            # stream (the handle pins its inode against later replacements).
            envelope = build_envelope(integrity_key, key, metadata, body_file)
            body_file.seek(0)
        else:
            # Header-only update: authenticate the body currently on disk.
            with open(body_name, "rb") as current_body:
                envelope = build_envelope(
                    integrity_key, key, metadata, current_body
                )

        # Atomic envelope (and tag) publication is the commit point.
        self._write(metadata_name, envelope)

    def _write_metadata_envelope(self, key: str, metadata: bytes) -> None:
        integrity_key = self._integrity_key
        if integrity_key is None:
            # Integrity mode is disabled; publish plain metadata.
            self._write(self._fn(key), metadata)
            return

        metadata_name = self._fn(key)
        body_name = metadata_name + ".body"
        try:
            with open(body_name, "rb") as body_file:
                envelope = build_envelope(
                    integrity_key, key, metadata, body_file
                )
        except FileNotFoundError:
            # set() arrived before set_body(): authenticate an empty body;
            # a later set_body() re-seals the envelope.
            envelope = build_envelope(integrity_key, key, metadata, b"")
        self._write(metadata_name, envelope)

    def _reseal_metadata(self, key: str) -> None:
        integrity_key = self._integrity_key
        if integrity_key is None:
            return

        metadata_name = self._fn(key)
        try:
            with open(metadata_name, "rb") as fh:
                envelope = fh.read()
        except FileNotFoundError:
            return

        parsed = parse_envelope(envelope)
        if parsed is None:
            # The metadata file holds plain serialized data.
            metadata = envelope
        else:
            _tag, metadata = parsed

        body_name = metadata_name + ".body"
        with open(body_name, "rb") as body_file:
            new_envelope = build_envelope(
                integrity_key, key, metadata, body_file
            )
        self._write(metadata_name, new_envelope)


def url_to_file_path(url: str, filecache: FileCache) -> str:
    """Return the file cache path based on the URL.

    This does not ensure the file exists!
    """
    key = CacheController.cache_url(url)
    return filecache._fn(key)
