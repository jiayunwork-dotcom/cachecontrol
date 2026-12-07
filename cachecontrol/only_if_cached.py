# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0

"""
Support for the ``Cache-Control: only-if-cached`` request directive.

A request carrying a standalone ``only-if-cached`` directive (no
value, directive name matched case-insensitively) is answered from the
cache only: a cache hit is returned as usual, while a cache miss
yields a synthesized ``504 Gateway Timeout`` response instead of
contacting the origin server.  The cache-only check never modifies the
cache, never adds conditional request headers and never initiates a
transport.
"""

from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING, Mapping

from requests import Response
from requests.structures import CaseInsensitiveDict

if TYPE_CHECKING:
    from requests import PreparedRequest

ONLY_IF_CACHED = "only-if-cached"


def has_only_if_cached_directive(headers: Mapping[str, str]) -> bool:
    """
    Return True if the headers carry a standalone ``only-if-cached``
    cache-control directive.

    Only the bare directive is recognized (a token such as
    ``only-if-cached=1`` does not count); the directive name is
    matched case-insensitively.
    """
    cc_headers = headers.get("cache-control", headers.get("Cache-Control", ""))
    for token in cc_headers.split(","):
        token = token.strip()
        if not token or "=" in token:
            continue
        if token.lower() == ONLY_IF_CACHED:
            return True
    return False


def ensure_only_if_cached_directive(request: PreparedRequest) -> None:
    """
    Append a standalone ``only-if-cached`` directive to the request's
    Cache-Control header unless it already carries one, preserving any
    directives already present.
    """
    if has_only_if_cached_directive(request.headers):
        return
    existing = request.headers.get("Cache-Control", "")
    if existing.strip():
        request.headers["Cache-Control"] = f"{existing.strip()}, {ONLY_IF_CACHED}"
    else:
        request.headers["Cache-Control"] = ONLY_IF_CACHED


def cache_only_miss_response(request: PreparedRequest) -> Response:
    """
    Build the ``504 Gateway Timeout`` response returned when a
    cache-only request cannot be satisfied from the cache.

    The response carries an empty body (also readable when the request
    was made with ``stream=True``), is flagged ``from_cache = False``
    and points at the request and URL of the hop that missed.
    """
    assert request.url is not None
    resp = Response()
    resp.status_code = 504
    resp.reason = "Gateway Timeout"
    resp.url = request.url
    resp.request = request
    resp.headers = CaseInsensitiveDict()
    resp.raw = BytesIO(b"")
    resp._content = b""
    resp._content_consumed = True  # type: ignore[attr-defined]
    resp.from_cache = False  # type: ignore[attr-defined]
    return resp
