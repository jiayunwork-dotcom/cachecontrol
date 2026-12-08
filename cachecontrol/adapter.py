# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import functools
import weakref
import zlib
from typing import TYPE_CHECKING, Any, Collection, Mapping

from requests.adapters import HTTPAdapter

from cachecontrol.cache import DictCache
from cachecontrol.controller import PERMANENT_REDIRECT_STATUSES, CacheController
from cachecontrol.filewrapper import CallbackFileWrapper

if TYPE_CHECKING:
    from requests import PreparedRequest, Response
    from urllib3 import HTTPResponse

    from cachecontrol.cache import BaseCache
    from cachecontrol.heuristics import BaseHeuristic
    from cachecontrol.serialize import Serializer


class CacheControlAdapter(HTTPAdapter):
    invalidating_methods = {"PUT", "PATCH", "DELETE"}

    def __init__(
        self,
        cache: BaseCache | None = None,
        cache_etags: bool = True,
        controller_class: type[CacheController] | None = None,
        serializer: Serializer | None = None,
        heuristic: BaseHeuristic | None = None,
        cacheable_methods: Collection[str] | None = None,
        *args: Any,
        **kw: Any,
    ) -> None:
        super().__init__(*args, **kw)
        self.cache = DictCache() if cache is None else cache
        self.heuristic = heuristic
        self.cacheable_methods = cacheable_methods or ("GET",)

        controller_factory = controller_class or CacheController
        self.controller = controller_factory(
            self.cache, cache_etags=cache_etags, serializer=serializer
        )

        # Integrity tag of the verified cache version each in-flight
        # request's conditional headers were derived from.  Keyed by the
        # PreparedRequest so the 304 handling in build_response() can gate
        # the cache update without mutating the request itself.
        self._conditional_tokens: weakref.WeakKeyDictionary[
            PreparedRequest, bytes
        ] = weakref.WeakKeyDictionary()

        # Durable URL-group invalidation epoch captured before each eligible
        # range request goes to origin.  The range fragment capture callback
        # passes it back to the cache so a PUT/PATCH/DELETE (or a clearing
        # process) that landed while the GET was in flight prevents the late
        # fragment from being published.
        self._range_fetch_epochs: weakref.WeakKeyDictionary[
            PreparedRequest, int
        ] = weakref.WeakKeyDictionary()

    @staticmethod
    def _range_caching_enabled(cache: BaseCache) -> bool:
        return bool(getattr(cache, "cache_ranges", False))

    def send(
        self,
        request: PreparedRequest,
        stream: bool = False,
        timeout: None | float | tuple[float, float] | tuple[float, None] = None,
        verify: bool | str = True,
        cert: (None | bytes | str | tuple[bytes | str, bytes | str]) = None,
        proxies: Mapping[str, str] | None = None,
        cacheable_methods: Collection[str] | None = None,
    ) -> Response:
        """
        Send a request. Use the request information to see if it
        exists in the cache and cache the response if we need to and can.
        """
        cacheable = cacheable_methods or self.cacheable_methods
        if request.method in cacheable:
            # Byte-range fragment assembly takes precedence for the strict
            # eligible Range shape.  Range requests otherwise bypass the
            # whole-package cache (see CacheController._load_cache_entry).
            range_info = None
            if self._range_caching_enabled(self.cache):
                range_info = self.controller.range_request_info(request)
                if range_info is not None:
                    cached_range = self.controller.cached_range_request(
                        request, info=range_info
                    )
                    if cached_range is not None:
                        return self.build_response(
                            request, cached_range, from_cache=True
                        )

            try:
                cached_response = self.controller.cached_request(request)
            except zlib.error:
                cached_response = None
            if cached_response:
                return self.build_response(request, cached_response, from_cache=True)

            # check for etags and add headers if appropriate
            conditional_headers, integrity_token = (
                self.controller.conditional_request_headers(request)
            )
            request.headers.update(conditional_headers)
            # Arm the strict 304 gate only when CacheControl itself added
            # conditional headers derived from a verified entry.  If no
            # conditional headers were added (or the cache is not
            # integrity-protected), the legacy 304 handling applies.
            if conditional_headers and integrity_token is not None:
                self._conditional_tokens[request] = integrity_token
            else:
                self._conditional_tokens.pop(request, None)

            # Arm the range-fragment invalidation gate for an eligible range
            # request that missed the fragment cache and is about to hit the
            # network with its original headers untouched.
            if range_info is not None:
                self._range_fetch_epochs[request] = (
                    self.controller.begin_range_fetch(request)
                )
            else:
                self._range_fetch_epochs.pop(request, None)

        resp = super().send(request, stream, timeout, verify, cert, proxies)

        return resp

    def build_response(  # type: ignore[override]
        self,
        request: PreparedRequest,
        response: HTTPResponse,
        from_cache: bool = False,
        cacheable_methods: Collection[str] | None = None,
    ) -> Response:
        """
        Build a response by making a request or using the cache.

        This will end up calling send and returning a potentially
        cached response
        """
        cacheable = cacheable_methods or self.cacheable_methods
        if not from_cache and request.method in cacheable:
            # Check for any heuristics that might update headers
            # before trying to cache.
            if self.heuristic:
                response = self.heuristic.apply(response)

            # apply any expiration heuristics
            if response.status == 304:
                # We must have sent an ETag request. This could mean
                # that we've been expired already or that we simply
                # have an etag. In either case, we want to try and
                # update the cache if that is the case.
                #
                # For an integrity-protected cache, the token records the
                # exact verified version the conditional headers came from;
                # update_cached_response() refuses to apply the 304 unless
                # that version is still the current valid cache entry.
                expected_token = self._conditional_tokens.get(request)
                cached_response = self.controller.update_cached_response(
                    request, response, expected_token=expected_token
                )

                if cached_response is not response:
                    from_cache = True

                # We are done with the server response, read a
                # possible response body (compliant servers will
                # not return one, but we cannot be 100% sure) and
                # release the connection back to the pool.
                response.read(decode_content=False)
                response.release_conn()

                response = cached_response

            # We always cache the 301 responses
            elif int(response.status) in PERMANENT_REDIRECT_STATUSES:
                self.controller.cache_response(request, response)
            else:
                # Wrap the response file with a wrapper that will cache the
                #   response when the stream has been consumed.
                range_epoch = self._range_fetch_epochs.get(request)
                if range_epoch is not None and response.status == 206:
                    # Eligible range request: tee the fully collected 206
                    # into an authenticated range fragment (validation rules
                    # are applied by the controller/cache).  The origin
                    # response itself is delivered untouched.
                    cache_callback = functools.partial(
                        self.controller.cache_range_response,
                        request,
                        weakref.ref(response),
                        fetch_epoch=range_epoch,
                    )
                else:
                    cache_callback = functools.partial(
                        self.controller.cache_response, request, weakref.ref(response)
                    )
                response._fp = CallbackFileWrapper(  # type: ignore[assignment]
                    response._fp,  # type: ignore[arg-type]
                    cache_callback,
                )
                if response.chunked:
                    super_update_chunk_length = response.__class__._update_chunk_length

                    def _update_chunk_length(
                        weak_self: weakref.ReferenceType[HTTPResponse],
                    ) -> None:
                        self = weak_self()
                        if self is None:
                            return

                        super_update_chunk_length(self)
                        if self.chunk_left == 0:
                            self._fp._close()  # type: ignore[union-attr]

                    response._update_chunk_length = functools.partial(  # type: ignore[method-assign]
                        _update_chunk_length, weakref.ref(response)
                    )

        resp: Response = super().build_response(request, response)

        # See if we should invalidate the cache.
        if request.method in self.invalidating_methods and resp.ok:
            assert request.url is not None
            cache_url = self.controller.cache_url(request.url)
            self.cache.delete(cache_url)
            # Range fragments live in a separate authenticated store and are
            # keyed by normalized URL as well; a successful mutation clears
            # every fragment group for this URL in every sharing process.
            clear_range_segments = getattr(
                self.cache, "clear_range_segments", None
            )
            if self._range_caching_enabled(self.cache) and callable(
                clear_range_segments
            ):
                clear_range_segments(cache_url)

        # Give the request a from_cache attr to let people use it
        resp.from_cache = from_cache  # type: ignore[attr-defined]

        return resp

    def close(self) -> None:
        self.cache.close()
        super().close()  # type: ignore[no-untyped-call]
