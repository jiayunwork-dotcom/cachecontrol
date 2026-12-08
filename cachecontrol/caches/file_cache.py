# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
import time
from contextlib import AbstractContextManager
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
from cachecontrol.ranges import (
    RangeAssemblyReader,
    RangeHit,
    RangeRecord,
    RangeRequest,
    VerifiedRangeSegment,
    encode_range_record,
    plan_coverage,
    range_logical_key,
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

    def _write(self, path: str, data: bytes | bytearray | memoryview) -> None:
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

    Pass ``cache_ranges=True`` (which requires ``integrity_key``) to enable
    resumable-download fragment caching: eligible single-range ``GET``
    requests with a quoted ``If-Range`` ETag store fully read, validated
    ``206`` fragments and assemble any requested interval from verified,
    unexpired fragments sharing the normalized URL, ETag and total length.
    The default ``cache_ranges=False`` preserves the historical behaviour and
    never touches the fragment store.  Any non-``bool`` ``cache_ranges``
    value, or enabling it without an integrity key, raises ``ValueError``.
    """

    def __init__(
        self,
        directory: str | Path,
        integrity_key: bytes | None = None,
        cache_ranges: bool = False,
        forever: bool = False,
        filemode: int = 0o0600,
        dirmode: int = 0o0700,
        lock_class: type[BaseFileLock] | None = None,
    ) -> None:
        # Validate the key before importing/using filelock so an invalid
        # value always raises ValueError, regardless of the environment.
        self._integrity_key = validate_integrity_key(integrity_key)

        # Strict bool check: ``1``/``0``/``None``/strings are rejected even
        # though some are truthy/falsy.
        if not isinstance(cache_ranges, bool):
            raise ValueError(
                "cache_ranges must be a bool (True or False); "
                f"got {type(cache_ranges).__name__}"
            )
        if cache_ranges and self._integrity_key is None:
            raise ValueError(
                "cache_ranges=True requires an integrity_key (exactly 32 "
                "bytes of bytes) so every range fragment can be "
                "authenticated; generate one with "
                "``secrets.token_bytes(32)``"
            )
        self._cache_ranges = cache_ranges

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

    @property
    def cache_ranges(self) -> bool:
        """Whether authenticated byte-range fragment caching is enabled."""
        return self._cache_ranges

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

    # ------------------------------------------------------------------
    # Authenticated byte-range fragment storage (cache_ranges=True)
    # ------------------------------------------------------------------

    def _range_group_dir(self, cache_url: str) -> Path:
        """Directory holding every fragment group for one normalized URL."""
        url_hash = hashlib.sha256(cache_url.encode("utf-8")).hexdigest()
        return Path(self.directory) / "ranges" / "v1" / "groups" / url_hash

    @staticmethod
    def _range_etag_dir(group_dir: Path, etag: str) -> Path:
        etag_hash = hashlib.sha256(etag.encode("utf-8")).hexdigest()
        return group_dir / "etags" / etag_hash

    def _range_group_lock(
        self, group_dir: Path
    ) -> AbstractContextManager[BaseFileLock]:
        group_dir.mkdir(parents=True, exist_ok=True)
        return self.lock_class(str(group_dir / "group.lock"))

    @staticmethod
    def _read_range_epoch(group_dir: Path) -> int:
        """Read the durable invalidation epoch (``0`` before first clear)."""
        state_path = group_dir / "state.json"
        try:
            payload = json.loads(state_path.read_text(encoding="utf-8"))
            return int(payload.get("epoch", 0))
        except (FileNotFoundError, OSError, ValueError, TypeError):
            return 0

    def _write_range_epoch(self, group_dir: Path, epoch: int) -> None:
        self._write(
            str(group_dir / "state.json"),
            json.dumps({"epoch": epoch}).encode("utf-8"),
        )

    def begin_range_fetch(self, cache_url: str) -> int:
        """Return the URL group's invalidation epoch for an in-flight GET.

        The value is compared again when a completed 206 fragment is about
        to be stored, so a ``PUT``/``PATCH``/``DELETE`` (or a clearing
        process) that invalidated the URL while the origin request was in
        flight prevents that late fragment from being published.
        """
        if not self._cache_ranges:
            return 0
        return self._read_range_epoch(self._range_group_dir(cache_url))

    def clear_range_segments(self, cache_url: str) -> None:
        """Atomically invalidate every range fragment for a normalized URL.

        Bumps the group epoch (so in-flight fetches cannot republish) and
        removes all ETag fragment groups.  The epoch state and lock files are
        retained so old fetch tokens can always be compared.
        """
        if not self._cache_ranges:
            return

        group_dir = self._range_group_dir(cache_url)
        with self._range_group_lock(group_dir):
            epoch = self._read_range_epoch(group_dir) + 1
            # Publish the new epoch before removing fragments; both happen
            # under the same cross-process group lock.
            self._write_range_epoch(group_dir, epoch)
            etags_dir = group_dir / "etags"
            if etags_dir.exists():
                shutil.rmtree(etags_dir, ignore_errors=True)

    def lookup_range(
        self, cache_url: str, request: RangeRequest
    ) -> RangeHit | None:
        """Assemble a verified, unexpired coverage of ``request``.

        Only fragments with the same normalized URL, the request's ETag, a
        common total length and a future expiry time, and whose envelope and
        body authenticate with the integrity key, are considered.  Returns
        ``None`` when the interval cannot be covered completely.
        """
        key = self._integrity_key
        if not self._cache_ranges or key is None:
            return None

        group_dir = self._range_group_dir(cache_url)
        etag_dir = self._range_etag_dir(group_dir, request.etag)
        if not etag_dir.is_dir():
            return None

        now = time.time()
        segments = self._load_verified_segments(
            etag_dir, cache_url, request.etag, key, now
        )
        if not segments:
            return None

        by_total: dict[int, list[VerifiedRangeSegment]] = {}
        for segment in segments:
            by_total.setdefault(segment.record.total, []).append(segment)

        for total, group_segments in by_total.items():
            pieces = plan_coverage(request.start, request.end, group_segments)
            if pieces is None:
                continue

            used_handles = {id(piece.body) for piece in pieces}
            for segment in segments:
                if id(segment.body) not in used_handles:
                    segment.body.close()

            reader = RangeAssemblyReader(pieces)
            return RangeHit(
                start=request.start,
                end=request.end,
                total=total,
                etag=request.etag,
                reader=reader,
            )

        for segment in segments:
            segment.body.close()
        return None

    def _load_verified_segments(
        self,
        etag_dir: Path,
        cache_url: str,
        etag: str,
        key: bytes,
        now: float,
    ) -> list[VerifiedRangeSegment]:
        """Load and authenticate every unexpired fragment in an ETag group."""
        segments: list[VerifiedRangeSegment] = []

        try:
            seg_paths = sorted(etag_dir.glob("*.seg"))
        except OSError:
            # The group directory can be removed by a concurrent clear while
            # this lock-free read is scanning; treat that as "no fragments".
            return segments

        for seg_path in seg_paths:
            try:
                envelope = seg_path.read_bytes()
            except OSError:
                continue

            parsed = parse_envelope(envelope)
            if parsed is None:
                continue
            _tag, record_bytes = parsed
            record = RangeRecord.decode(record_bytes)
            if record is None:
                continue
            if record.url != cache_url or record.etag != etag:
                continue
            # Expiry is part of the authenticated record; the pre-check just
            # avoids hashing bodies of obviously stale fragments.
            if record.expires_at <= now:
                continue

            body_path = seg_path.with_suffix(".body")
            try:
                body_file = open(body_path, "rb")
            except OSError:
                continue

            logical_key = range_logical_key(
                cache_url, etag, record.start, record.end
            )
            try:
                verified = verify_envelope(
                    key, logical_key, envelope, body_file
                )
            except OSError:
                verified = None
            if verified is None:
                body_file.close()
                logger.warning(
                    "Range fragment %r failed integrity verification; ignored",
                    seg_path.name,
                )
                continue

            body_file.seek(0)
            segments.append(VerifiedRangeSegment(record=record, body=body_file))

        return segments

    def store_range_segment(
        self,
        cache_url: str,
        request: RangeRequest,
        *,
        start: int,
        end: int,
        total: int,
        expires_at: float,
        body: bytes | bytearray | memoryview,
        fetch_epoch: int | None = None,
    ) -> str:
        """Validate conflict rules and atomically publish one fragment.

        Returns one of ``"stored"``, ``"conflict-cleared"`` (the new fragment
        conflicted with a verified unexpired sibling: the whole ETag group
        was cleared and the new fragment discarded) or ``"invalidated"`` (the
        URL group was cleared after the originating fetch started).

        The group lock makes the conflict check and publication atomic across
        threads and processes sharing the directory.
        """
        key = self._integrity_key
        if not self._cache_ranges or key is None:
            return "disabled"

        group_dir = self._range_group_dir(cache_url)
        etag_dir = self._range_etag_dir(group_dir, request.etag)

        with self._range_group_lock(group_dir):
            current_epoch = self._read_range_epoch(group_dir)
            if fetch_epoch is not None and current_epoch != fetch_epoch:
                logger.info(
                    "Discarding range fragment for %s: URL group was "
                    "invalidated while the origin request was in flight",
                    cache_url,
                )
                return "invalidated"

            etag_dir.mkdir(parents=True, exist_ok=True)
            now = time.time()

            if self._range_group_conflicts(
                etag_dir,
                cache_url,
                request.etag,
                start=start,
                end=end,
                total=total,
                new_body=body,
                key=key,
                now=now,
            ):
                logger.warning(
                    "Range fragment conflict for URL %s ETag %s; clearing "
                    "the fragment group and discarding the new fragment",
                    cache_url,
                    request.etag,
                )
                shutil.rmtree(etag_dir, ignore_errors=True)
                return "conflict-cleared"

            record = RangeRecord(
                url=cache_url,
                etag=request.etag,
                start=start,
                end=end,
                total=total,
                expires_at=expires_at,
            )
            record_bytes = encode_range_record(record)
            logical_key = range_logical_key(
                cache_url, request.etag, start, end
            )

            segment_name = f"{start}-{end}"
            body_path = etag_dir / f"{segment_name}.body"
            envelope_path = etag_dir / f"{segment_name}.seg"

            # Body first, authenticated envelope last: the envelope replace is
            # the single commit point for readers.
            self._write(str(body_path), body)
            envelope = build_envelope(key, logical_key, record_bytes, body)
            self._write(str(envelope_path), envelope)
            return "stored"

    def _range_group_conflicts(
        self,
        etag_dir: Path,
        cache_url: str,
        etag: str,
        *,
        start: int,
        end: int,
        total: int,
        new_body: bytes | bytearray | memoryview,
        key: bytes,
        now: float,
    ) -> bool:
        """Return ``True`` when the new fragment disagrees with a verified,
        unexpired fragment of the same URL/ETag group.

        Conflict means a different total length, or overlapping bytes that
        differ.  Expired, unverifiable or non-matching records are ignored.
        """
        if not etag_dir.is_dir():
            return False

        for seg_path in sorted(etag_dir.glob("*.seg")):
            try:
                envelope = seg_path.read_bytes()
            except OSError:
                continue

            parsed = parse_envelope(envelope)
            if parsed is None:
                continue
            _tag, record_bytes = parsed
            record = RangeRecord.decode(record_bytes)
            if record is None:
                continue
            if record.url != cache_url or record.etag != etag:
                continue
            if record.expires_at <= now:
                continue
            if record.total != total:
                return True

            overlap_start = max(record.start, start)
            overlap_end = min(record.end, end)
            if overlap_start > overlap_end:
                continue

            body_path = seg_path.with_suffix(".body")
            try:
                with open(body_path, "rb") as existing_body:
                    logical_key = range_logical_key(
                        cache_url, etag, record.start, record.end
                    )
                    verified = verify_envelope(
                        key, logical_key, envelope, existing_body
                    )
                    if verified is None:
                        # Cannot trust this sibling; do not treat it as a
                        # conflict source or as coverage.
                        continue

                    existing_body.seek(overlap_start - record.start)
                    new_offset = overlap_start - start
                    remaining = overlap_end - overlap_start + 1
                    while remaining > 0:
                        chunk = existing_body.read(min(_RANGE_COMPARE_CHUNK, remaining))
                        if not chunk:
                            return True
                        new_chunk = bytes(
                            new_body[new_offset : new_offset + len(chunk)]
                        )
                        if chunk != new_chunk:
                            return True
                        remaining -= len(chunk)
                        new_offset += len(chunk)
            except OSError:
                continue

        return False


#: Chunk size used when comparing overlapping fragment bytes.
_RANGE_COMPARE_CHUNK = 64 * 1024


def url_to_file_path(url: str, filecache: FileCache) -> str:
    """Return the file cache path based on the URL.

    This does not ensure the file exists!
    """
    key = CacheController.cache_url(url)
    return filecache._fn(key)
