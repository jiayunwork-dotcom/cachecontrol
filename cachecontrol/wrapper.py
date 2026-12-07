# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Any, Collection

from requests import PreparedRequest
from requests.hooks import dispatch_hook

from cachecontrol.adapter import CacheControlAdapter
from cachecontrol.cache import DictCache
from cachecontrol.only_if_cached import (
    cache_only_miss_response,
    ensure_only_if_cached_directive,
    has_only_if_cached_directive,
)

if TYPE_CHECKING:
    import requests
    from requests import Response

    from cachecontrol.cache import BaseCache
    from cachecontrol.controller import CacheController
    from cachecontrol.heuristics import BaseHeuristic
    from cachecontrol.serialize import Serializer


def CacheControl(
    sess: requests.Session,
    cache: BaseCache | None = None,
    cache_etags: bool = True,
    serializer: Serializer | None = None,
    heuristic: BaseHeuristic | None = None,
    controller_class: type[CacheController] | None = None,
    adapter_class: type[CacheControlAdapter] | None = None,
    cacheable_methods: Collection[str] | None = None,
) -> requests.Session:
    cache = DictCache() if cache is None else cache
    adapter_class = adapter_class or CacheControlAdapter
    adapter = adapter_class(
        cache,
        cache_etags=cache_etags,
        serializer=serializer,
        heuristic=heuristic,
        controller_class=controller_class,
        cacheable_methods=cacheable_methods,
    )
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)

    _install_only_if_cached_support(sess)

    return sess


def _install_only_if_cached_support(sess: requests.Session) -> None:
    """
    Make a wrapped session honor ``Cache-Control: only-if-cached``
    across a whole redirect chain.

    Two session hooks are installed:

    * ``send`` answers a cache-only request whose URL resolves (per
      the session's own mount rules) to an adapter that is not a
      :class:`CacheControlAdapter` with a synthesized 504 response,
      without calling that adapter's ``send``.
    * ``rebuild_auth`` re-attaches the directive to the next hop's
      request whenever the previous hop carried it, so the cache-only
      requirement survives cross-host redirects and custom
      ``rebuild_auth`` implementations that drop the ``Cache-Control``
      header.

    Requests without the directive are passed through untouched, so
    concurrent ordinary requests on the same session (including ones
    issued from response hooks) still reach the origin server.
    """
    if getattr(sess, "_cachecontrol_only_if_cached_installed", False):
        return
    sess._cachecontrol_only_if_cached_installed = True  # type: ignore[attr-defined]

    original_send = sess.send
    original_rebuild_auth = sess.rebuild_auth

    @functools.wraps(original_send)
    def send(request: PreparedRequest, **kwargs: Any) -> Response:
        # Unprepared requests fall through so Session.send can raise
        # its usual ValueError.
        if isinstance(request, PreparedRequest) and has_only_if_cached_directive(  # type: ignore[redundant-expr]
            request.headers
        ):
            assert request.url is not None
            adapter = sess.get_adapter(request.url)
            if not isinstance(adapter, CacheControlAdapter):
                # The hop resolved to an adapter that cannot serve from
                # this cache: answer 504 without calling its send().
                return _cache_only_miss(sess, request, **kwargs)
        return original_send(request, **kwargs)

    @functools.wraps(original_rebuild_auth)
    def rebuild_auth(prepared_request: PreparedRequest, response: Response) -> None:
        original_rebuild_auth(prepared_request, response)  # type: ignore[no-untyped-call]
        previous_headers = getattr(getattr(response, "request", None), "headers", None)
        if previous_headers is not None and has_only_if_cached_directive(
            previous_headers
        ):
            ensure_only_if_cached_directive(prepared_request)

    sess.send = send  # type: ignore[method-assign]
    sess.rebuild_auth = rebuild_auth  # type: ignore[method-assign]


def _cache_only_miss(
    sess: requests.Session, request: PreparedRequest, **kwargs: Any
) -> Response:
    """
    Answer a cache-only request with a 504 when no CacheControl
    adapter is in charge of the URL, mirroring the post-processing of
    ``requests.Session.send`` (response hooks, redirect resolution and
    history assembly) so the hop behaves like any other response.
    """
    allow_redirects = kwargs.pop("allow_redirects", True)

    resp = cache_only_miss_response(request)
    resp = dispatch_hook("response", request.hooks, resp, **kwargs)  # type: ignore[no-untyped-call]

    history: list[Response]
    if allow_redirects:
        gen = sess.resolve_redirects(resp, request, **kwargs)
        history = [r for r in gen]
    else:
        history = []

    if history:
        history.insert(0, resp)
        resp = history.pop()
        resp.history = history

    return resp
