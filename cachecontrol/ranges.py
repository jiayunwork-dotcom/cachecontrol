# SPDX-FileCopyrightText: 2026 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Byte-range fragment caching for resumable downloads.

When ``SeparateBodyFileCache`` is constructed with ``cache_ranges=True``
(which requires an ``integrity_key``), eligible ``GET`` requests carrying a
single ``Range: bytes=A-B`` header together with a quoted strong ``If-Range``
ETag can be answered from previously stored, HMAC-verified 206 fragments.
Several fragments covering one requested interval are concatenated into a
single ``206 Partial Content`` response, streamed straight from the pinned
fragment body files.

This module contains the transport-independent pieces:

* strict parsing of the eligible request shape and of the accepted ``206``
  response shape;
* the authenticated fragment record codec (the record itself is sealed by the
  integrity envelope in :mod:`cachecontrol.integrity`);
* :class:`RangeAssemblyReader`, a file-like reader that concatenates the
  verified fragment files backing one hit while keeping every handle pinned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import IO, Mapping, NamedTuple, cast

import msgpack

#: Record format marker version.
RANGE_RECORD_VERSION = 1

#: Domain/namespace prefix for the envelope cache-key binding of fragments.
RANGE_KEY_PREFIX = "cachecontrol.range/v1"

#: How many bytes are compared/hashed at a time.
_CHUNK_SIZE = 64 * 1024

# ``Range: bytes=A-B`` with decimal, non-negative A and B.  The whole value
# must match: no suffix ranges (``bytes=-N``), no open-ended ranges
# (``bytes=A-``) and no comma-separated range sets are accepted.
_RANGE_REQUEST_RE = re.compile(r"^bytes=(\d+)-(\d+)$")

# ``Content-Range: bytes A-B/N`` (``N`` is the complete representation length).
_CONTENT_RANGE_RE = re.compile(r"^bytes (\d+)-(\d+)/(\d+)$")

# A strong ETag stored as a non-empty double-quoted opaque tag.  The quotes
# are part of the value and are compared verbatim with the response ETag.
_QUOTED_ETAG_RE = re.compile(r'^"([^"]+)"$')

# Strict positive decimal integer (no sign, no whitespace inside).
_POSITIVE_INT_RE = re.compile(r"^[0-9]+$")

#: Request headers that disqualify a range request from fragment handling.
_FORBIDDEN_REQUEST_HEADERS = frozenset({"authorization", "cookie", "cache-control"})

#: Response headers that disqualify a 206 fragment from being stored.
_FORBIDDEN_RESPONSE_HEADERS = frozenset({"vary", "set-cookie", "content-encoding"})


@dataclass(frozen=True)
class RangeRequest:
    """The parsed, accepted shape of a range request."""

    start: int
    end: int
    #: The raw ``If-Range`` value, including its surrounding quotes, e.g.
    #: ``'"etag-1"'``.  This is exactly the ETag the origin 206 must carry.
    etag: str


class RangeResponseSpec(NamedTuple):
    """Validated facts of a storeable ``206`` response."""

    etag: str
    start: int
    end: int
    total: int
    max_age: int


class RangeRecord(NamedTuple):
    """The authenticated metadata carried inside a fragment envelope."""

    url: str
    etag: str
    start: int
    end: int
    total: int
    expires_at: float

    def encode(self) -> bytes:
        return encode_range_record(self)

    @classmethod
    def decode(cls, data: bytes) -> RangeRecord | None:
        return decode_range_record(data)


class VerifiedRangeSegment(NamedTuple):
    """A fragment whose envelope and body have passed verification."""

    record: RangeRecord
    body: IO[bytes]


class RangeHit(NamedTuple):
    """A complete, verified coverage of a requested interval."""

    start: int
    end: int
    total: int
    etag: str
    reader: RangeAssemblyReader


class _Piece(NamedTuple):
    """One contiguous output interval served from one fragment file."""

    body: IO[bytes]
    #: Absolute file offset of the first byte this piece contributes.
    file_offset: int
    length: int


def parse_quoted_etag(value: str | None) -> str | None:
    """Return the stripped raw ETag value when ``value`` is a quoted non-empty
    strong ETag (e.g. ``'"abc"'``), otherwise ``None``."""
    if value is None:
        return None
    candidate = value.strip()
    if _QUOTED_ETAG_RE.match(candidate):
        return candidate
    return None


def parse_range_request(headers: Mapping[str, str]) -> RangeRequest | None:
    """Parse and validate the request header shape required for fragments.

    Returns a :class:`RangeRequest` only for a single
    ``Range: bytes=A-B`` interval with ``0 <= A <= B``, an ``If-Range`` that
    is a non-empty double-quoted ETag, and none of the disqualifying request
    headers (``Authorization``, ``Cookie``, ``Cache-Control`` or any other
    ``If-*`` header besides ``If-Range``).
    """
    range_value = headers.get("Range")
    if range_value is None:
        return None

    match = _RANGE_REQUEST_RE.match(range_value.strip())
    if match is None:
        return None

    start = int(match.group(1))
    end = int(match.group(2))
    if start > end:
        return None

    etag = parse_quoted_etag(headers.get("If-Range"))
    if etag is None:
        return None

    for name in headers:
        lowered = name.lower()
        if lowered in _FORBIDDEN_REQUEST_HEADERS:
            return None
        if lowered.startswith("if-") and lowered != "if-range":
            return None

    return RangeRequest(start=start, end=end, etag=etag)


def parse_public_max_age(cache_control: str | None) -> int | None:
    """Parse ``Cache-Control: public, max-age=M``.

    The header must carry the ``public`` directive and a ``max-age`` value
    that is a strictly positive decimal integer.  Additional directives are
    tolerated; the required semantics are the two named directives.
    """
    if not cache_control:
        return None

    has_public = False
    max_age: int | None = None
    for raw_directive in cache_control.split(","):
        directive = raw_directive.strip()
        if not directive:
            continue
        name, separator, value = directive.partition("=")
        name = name.strip().lower()
        if name == "public" and not separator:
            has_public = True
        elif name == "max-age" and separator:
            candidate = value.strip()
            if _POSITIVE_INT_RE.match(candidate):
                max_age = int(candidate)

    if has_public and max_age is not None and max_age > 0:
        return max_age
    return None


def validate_range_response(
    request: RangeRequest,
    headers: Mapping[str, str],
    body_length: int,
    *,
    status: int = 206,
) -> RangeResponseSpec | None:
    """Validate a fully read origin ``206`` against the stored-fragment rules.

    All conditions from the feature specification are checked:

    * status ``206``;
    * response ``ETag`` equals the request ``If-Range`` value;
    * ``Content-Range: bytes A-B/N`` with the same ``A-B`` as the request and
      ``B < N``;
    * the collected body is exactly ``B - A + 1`` bytes long;
    * no ``Vary``, ``Set-Cookie`` or ``Content-Encoding`` response header;
    * ``Cache-Control`` includes ``public`` and a positive integer
      ``max-age=M``.
    """
    if status != 206:
        return None

    for forbidden in _FORBIDDEN_RESPONSE_HEADERS:
        # Membership works for both CaseInsensitiveDict and plain dicts.
        if any(name.lower() == forbidden for name in headers):
            return None

    etag_header = headers.get("ETag", headers.get("etag"))
    if etag_header is None or etag_header.strip() != request.etag:
        return None
    etag = etag_header.strip()

    content_range = headers.get("Content-Range", headers.get("content-range"))
    if content_range is None:
        return None
    match = _CONTENT_RANGE_RE.match(content_range.strip())
    if match is None:
        return None

    start = int(match.group(1))
    end = int(match.group(2))
    total = int(match.group(3))

    if start != request.start or end != request.end:
        return None
    if start > end or end >= total:
        return None
    if body_length != end - start + 1:
        return None

    max_age = parse_public_max_age(
        headers.get("Cache-Control", headers.get("cache-control"))
    )
    if max_age is None:
        return None

    return RangeResponseSpec(
        etag=etag,
        start=start,
        end=end,
        total=total,
        max_age=max_age,
    )


def range_logical_key(url: str, etag: str, start: int, end: int) -> str:
    """The stable identity bound into a fragment's integrity envelope."""
    return f"{RANGE_KEY_PREFIX}:{url}:{etag}:{start}-{end}"


def encode_range_record(record: RangeRecord | Mapping[str, object]) -> bytes:
    if isinstance(record, RangeRecord):
        data = {
            "v": RANGE_RECORD_VERSION,
            "url": record.url,
            "etag": record.etag,
            "start": record.start,
            "end": record.end,
            "total": record.total,
            "expires_at": record.expires_at,
        }
    else:
        data = dict(record)
        data["v"] = RANGE_RECORD_VERSION
    # msgpack ships no inline type information; the payload is always bytes.
    return cast(bytes, msgpack.packb(data, use_bin_type=True))


def decode_range_record(data: bytes) -> RangeRecord | None:
    try:
        obj = msgpack.unpackb(data, raw=False)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict) or obj.get("v") != RANGE_RECORD_VERSION:
        return None
    try:
        return RangeRecord(
            url=str(obj["url"]),
            etag=str(obj["etag"]),
            start=int(obj["start"]),
            end=int(obj["end"]),
            total=int(obj["total"]),
            expires_at=float(obj["expires_at"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def plan_coverage(
    request_start: int,
    request_end: int,
    segments: list[VerifiedRangeSegment],
) -> list[_Piece] | None:
    """Plan a streaming chain of fragments covering ``[request_start,
    request_end]``.

    The greedy walk always advances past the current position and picks the
    verified fragment reaching farthest.  Overlapping fragments are guaranteed
    to carry identical bytes by the store-time conflict checks, so any
    covering fragment yields the correct bytes.  Return ``None`` when some
    position is not covered.
    """
    pieces: list[_Piece] = []
    position = request_start

    while position <= request_end:
        covering = [
            segment
            for segment in segments
            if segment.record.start <= position <= segment.record.end
        ]
        if not covering:
            return None

        best = max(
            covering,
            key=lambda segment: (segment.record.end, segment.record.start),
        )
        chunk_end = min(best.record.end, request_end)
        pieces.append(
            _Piece(
                body=best.body,
                file_offset=position - best.record.start,
                length=chunk_end - position + 1,
            )
        )
        position = chunk_end + 1

    return pieces


class RangeAssemblyReader:
    """File-like reader concatenating the pieces of a range hit.

    Reads are served from the pinned fragment file handles captured at hit
    time, so replacing or deleting the group directory in another process
    (or thread) cannot change the bytes delivered by an already-returned
    streamed response.
    """

    def __init__(self, pieces: list[_Piece]) -> None:
        self._pieces = pieces
        self._index = 0
        self._piece_offset = 0
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def read(self, amt: int | None = None) -> bytes:
        if self._closed:
            return b""

        wanted_total = self._remaining_hint(amt)

        output = bytearray()
        while len(output) < wanted_total and self._index < len(self._pieces):
            piece = self._pieces[self._index]

            if self._piece_offset == 0:
                piece.body.seek(piece.file_offset)

            wanted = min(wanted_total - len(output), piece.length - self._piece_offset)
            chunk = self._read_exact(piece.body, wanted)
            if not chunk:
                # A verified fragment must contain its declared interval; a
                # short read means the handle is unusable.  Advance rather
                # than spinning; urllib3 surfaces the truncation.
                self._advance_piece()
                continue

            output.extend(chunk)
            self._piece_offset += len(chunk)
            if self._piece_offset >= piece.length:
                self._advance_piece()

        return bytes(output)

    @staticmethod
    def _remaining_hint(amt: int | None) -> int:
        # ``None``/negative means "read everything"; callers passing a size
        # bound get at most that many bytes.
        if amt is None or amt < 0:
            return 2**63 - 1
        return amt

    @staticmethod
    def _read_exact(fh: IO[bytes], wanted: int) -> bytes:
        chunks: list[bytes] = []
        remaining = wanted
        while remaining > 0:
            chunk = fh.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _advance_piece(self) -> None:
        self._index += 1
        self._piece_offset = 0

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        handles: set[int] = set()
        for piece in self._pieces:
            if id(piece.body) not in handles:
                handles.add(id(piece.body))
                try:
                    piece.body.close()
                except OSError:
                    pass
        self._pieces = []

    def __enter__(self) -> RangeAssemblyReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
