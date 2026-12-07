# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0

"""
Tests for the ``Cache-Control: only-if-cached`` request directive.

A request carrying a standalone ``only-if-cached`` directive is
answered from the cache only: a cache hit is returned as usual, while
a cache miss yields a synthesized ``504 Gateway Timeout`` response
instead of contacting the origin server.
"""

import threading
import time
from unittest import mock

import pytest
import requests
from requests.adapters import HTTPAdapter
from urllib3 import HTTPResponse

from cachecontrol import CacheControl, CacheControlAdapter, CacheController
from cachecontrol.cache import DictCache
from cachecontrol.caches import SeparateBodyFileCache
from cachecontrol.integrity import INTEGRITY_KEY_SIZE
from cachecontrol.only_if_cached import (
    cache_only_miss_response,
    has_only_if_cached_directive,
)

from .utils import DummyRequest, DummyResponse

ONLY_IF_CACHED = {"Cache-Control": "only-if-cached"}


def use_wrapper():
    return CacheControl(requests.Session())


def use_adapter():
    sess = requests.Session()
    sess.mount("http://", CacheControlAdapter())
    return sess


@pytest.fixture(params=[use_adapter, use_wrapper])
def sess(url, request):
    sess = request.param()
    sess.get(url)
    yield sess
    sess.close()


@pytest.fixture()
def wrapped(url):
    sess = CacheControl(requests.Session())
    yield sess
    sess.close()


class TestDirectiveRecognition:
    @pytest.mark.parametrize(
        "value",
        [
            "only-if-cached",
            "ONLY-IF-CACHED",
            "Only-If-Cached",
            " only-if-cached  ",
            "max-age=5000, only-if-cached",
            "only-if-cached, no-store",
            "no-cache,only-if-cached",
        ],
    )
    def test_recognized(self, value):
        assert has_only_if_cached_directive({"Cache-Control": value})

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "no-cache",
            "only-if-cached=1",
            "only-if-cached=",
            "only-if-cached=true",
            "xonly-if-cached",
            "only-if-cached-x",
            'no-cache="only-if-cached"',
        ],
    )
    def test_not_recognized(self, value):
        assert not has_only_if_cached_directive({"Cache-Control": value})

    def test_lowercase_header_name(self):
        assert has_only_if_cached_directive({"cache-control": "only-if-cached"})


class TestCacheOnlyLookup:
    """Behavior shared by the wrapped session and the mounted adapter."""

    def test_hit_comes_from_cache(self, url, sess):
        resp = sess.get(url, headers=ONLY_IF_CACHED)
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert resp.content  # the cached body is served

    def test_hit_stream(self, url, sess):
        sess.get(url + "fixed_length")  # prime
        resp = sess.get(url + "fixed_length", headers=ONLY_IF_CACHED, stream=True)
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert resp.content == b"0123456789"

    def test_miss_returns_504(self, url, sess):
        resp = sess.get(url + "permalink", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert resp.from_cache is False
        assert resp.content == b""

    def test_miss_response_points_at_current_hop(self, url, sess):
        target = url + "permalink"
        resp = sess.get(target, headers=ONLY_IF_CACHED)
        assert resp.url == target
        assert resp.request.url == target

    def test_miss_stream_reads_empty_body(self, url, sess):
        resp = sess.get(url + "permalink", headers=ONLY_IF_CACHED, stream=True)
        assert resp.status_code == 504
        assert resp.content == b""
        assert list(resp.iter_content(chunk_size=1)) == []
        assert resp.raw.read() == b""

    def test_no_cache_still_misses(self, url, sess):
        resp = sess.get(url, headers={"Cache-Control": "only-if-cached, no-cache"})
        assert resp.status_code == 504
        assert resp.from_cache is False

    def test_max_age_zero_still_misses(self, url, sess):
        resp = sess.get(url, headers={"Cache-Control": "only-if-cached, max-age=0"})
        assert resp.status_code == 504
        assert resp.from_cache is False

    def test_directive_with_value_is_not_cache_only(self, url, sess):
        resp = sess.get(url + "permalink", headers={"Cache-Control": "only-if-cached=1"})
        assert resp.status_code == 200
        assert resp.from_cache is False

    def test_request_without_directive_is_unchanged(self, url, sess):
        resp = sess.get(url + "permalink")
        assert resp.status_code == 200
        assert resp.from_cache is False

    def test_uncacheable_method_misses(self, url, sess):
        resp = sess.post(url, headers=ONLY_IF_CACHED, data={"foo": "bar"})
        assert resp.status_code == 504
        assert resp.from_cache is False

    def test_miss_does_not_transport(self, url, sess):
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = sess.get(url + "permalink", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504

    def test_miss_adds_no_conditional_headers(self, url, sess):
        sess.get(url + "etag")  # cache an etag response
        prepared = sess.prepare_request(
            requests.Request("GET", url + "etag", headers=ONLY_IF_CACHED)
        )
        resp = sess.send(prepared)
        assert resp.status_code in (200, 504)
        assert "If-None-Match" not in prepared.headers
        assert "If-Modified-Since" not in prepared.headers

    def test_miss_does_not_modify_cache(self, url):
        cache = DictCache()
        sess = CacheControl(requests.Session(), cache=cache)
        sess.get(url)
        keys = set(cache.data)
        resp = sess.get(url + "permalink", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert set(cache.data) == keys
        sess.close()

    def test_miss_does_not_purge_stale_entry(self, url):
        cache = DictCache()
        sess = CacheControl(requests.Session(), cache=cache)
        controller = sess.get_adapter(url).controller

        # Seed a stale entry that carries no validator: a normal lookup
        # would purge it, a cache-only lookup must not.
        stale_url = url + "stale"
        req = requests.Request("GET", stale_url).prepare()
        old = HTTPResponse(
            body=b"old-body",
            status=200,
            headers={
                "Date": "Mon, 01 Jan 1990 00:00:00 GMT",
                "Content-Type": "text/plain",
            },
            preload_content=False,
        )
        cache.set(
            controller.cache_url(stale_url),
            controller.serializer.dumps(req, old, b"old-body"),
        )

        resp = sess.get(stale_url, headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert cache.get(controller.cache_url(stale_url)) is not None
        sess.close()

    def test_vary_rules_still_apply(self, url, sess):
        sess.get(url + "vary_accept", headers={"Accept": "text/html"})
        hit = sess.get(
            url + "vary_accept",
            headers={"Cache-Control": "only-if-cached", "Accept": "text/html"},
        )
        assert hit.status_code == 200
        assert hit.from_cache is True
        miss = sess.get(
            url + "vary_accept",
            headers={"Cache-Control": "only-if-cached", "Accept": "application/json"},
        )
        assert miss.status_code == 504
        assert miss.from_cache is False


class TestIntegrityCache:
    """The integrity_key hit rules are unchanged for cache-only lookups."""

    def make_session(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path), integrity_key=b"0" * INTEGRITY_KEY_SIZE
        )
        return CacheControl(requests.Session(), cache=cache), cache

    def seed(self, cache, url, body=b"seeded-body"):
        cc = CacheController(cache)
        headers = {
            "ETag": '"v1"',
            "Date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
            "Cache-Control": "max-age=5000",
        }
        cc._cache_set(cc.cache_url(url), DummyRequest(url, {}), DummyResponse(200, headers), body)

    def test_verified_entry_hits(self, url, tmp_path):
        sess, cache = self.make_session(tmp_path)
        self.seed(cache, url + "protected")
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = sess.get(url + "protected", headers=ONLY_IF_CACHED)
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert resp.content == b"seeded-body"
        sess.close()

    def test_tampered_entry_misses(self, url, tmp_path):
        sess, cache = self.make_session(tmp_path)
        cache_url = CacheController(cache).cache_url(url + "protected")
        self.seed(cache, url + "protected")
        # Tamper with the body outside the library so verification fails.
        with open(cache._fn(cache_url) + ".body", "wb") as fh:
            fh.write(b"forged-body")
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = sess.get(url + "protected", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert resp.from_cache is False
        sess.close()


class CacheControlStrippingSession(requests.Session):
    """A session whose custom rebuild_auth drops Cache-Control on the
    next hop, as some auth-rebuilding implementations do."""

    def rebuild_auth(self, prepared_request, response):
        super().rebuild_auth(prepared_request, response)
        prepared_request.headers.pop("Cache-Control", None)


class TestRedirectChains:
    """Cache-only redirect handling of the wrapped session."""

    def test_chain_served_from_cache(self, url, wrapped):
        wrapped.get(url + "permanent_redirect_cacheable")  # prime both hops
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = wrapped.get(url + "permanent_redirect_cacheable", headers=ONLY_IF_CACHED)
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert len(resp.history) == 1
        assert resp.history[0].status_code == 301
        assert resp.history[0].from_cache is True

    def test_last_hop_504_keeps_history(self, url, wrapped):
        wrapped.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = wrapped.get(url + "permanent_redirect", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert resp.from_cache is False
        assert resp.url == url + "permalink"
        assert resp.request.url == url + "permalink"
        assert len(resp.history) == 1
        assert resp.history[0].status_code == 301
        assert resp.history[0].from_cache is True

    def test_send_of_prepared_request(self, url, wrapped):
        wrapped.get(url + "permanent_redirect_cacheable")  # prime
        prepared = wrapped.prepare_request(
            requests.Request(
                "GET", url + "permanent_redirect_cacheable", headers=ONLY_IF_CACHED
            )
        )
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = wrapped.send(prepared)
        assert resp.status_code == 200
        assert resp.from_cache is True

    def test_custom_rebuild_auth_cannot_drop_directive(self, url):
        sess = CacheControl(CacheControlStrippingSession())
        sess.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = sess.get(url + "permanent_redirect", headers=ONLY_IF_CACHED)
        # /permalink is not cached: the chain must stay cache-only and
        # answer 504 rather than falling back to the origin.
        assert resp.status_code == 504
        assert len(resp.history) == 1
        assert resp.history[0].from_cache is True
        sess.close()

    def test_cross_host_redirect_stays_cache_only(self, url, wrapped):
        wrapped.get(url + "permanent_redirect_cross_host")  # prime both hosts
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = wrapped.get(url + "permanent_redirect_cross_host", headers=ONLY_IF_CACHED)
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert resp.url.startswith("http://localhost:")
        assert len(resp.history) == 1
        assert resp.history[0].from_cache is True

    def test_non_cachecontrol_adapter_is_not_called(self, url, wrapped):
        plain = HTTPAdapter()
        plain.send = mock.Mock(side_effect=AssertionError("transport used"))
        wrapped.mount(url + "permalink", plain)
        wrapped.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        resp = wrapped.get(url + "permanent_redirect", headers=ONLY_IF_CACHED)
        assert resp.status_code == 504
        assert resp.from_cache is False
        assert resp.url == url + "permalink"
        assert not plain.send.called
        assert len(resp.history) == 1
        assert resp.history[0].from_cache is True

    def test_allow_redirects_false_exposes_next(self, url, wrapped):
        wrapped.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        resp = wrapped.get(
            url + "permanent_redirect", headers=ONLY_IF_CACHED, allow_redirects=False
        )
        assert resp.status_code == 301
        assert resp.from_cache is True

        # The prepared next hop still carries the directive and can be
        # followed manually with session.send().
        next_req = resp.next
        assert next_req is not None
        assert has_only_if_cached_directive(next_req.headers)
        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp2 = wrapped.send(next_req)
        assert resp2.status_code == 504
        assert resp2.url == url + "permalink"

    def test_redirect_limit_is_respected(self, url, wrapped):
        wrapped.get(url + "redirect_loop", allow_redirects=False)  # prime 301
        with pytest.raises(requests.TooManyRedirects):
            wrapped.get(url + "redirect_loop", headers=ONLY_IF_CACHED)

    def test_response_hooks_run_once_per_hop(self, url, wrapped):
        wrapped.get(url + "permanent_redirect_cacheable")  # prime both hops
        calls = []

        def hook(resp, **kwargs):
            calls.append((resp.status_code, resp.url))
            return resp

        resp = wrapped.get(
            url + "permanent_redirect_cacheable",
            headers=ONLY_IF_CACHED,
            hooks={"response": hook},
        )
        assert resp.status_code == 200
        assert calls == [
            (301, url + "permanent_redirect_cacheable"),
            (200, url + "cache_60"),
        ]

    def test_response_hook_can_retarget_redirect(self, url, wrapped):
        wrapped.get(url + "cache_60")  # prime the hook's new target
        wrapped.get(url + "permanent_redirect", allow_redirects=False)  # prime 301

        def hook(resp, **kwargs):
            if resp.status_code == 301:
                resp.headers["Location"] = "/cache_60"
            return resp

        with mock.patch.object(
            HTTPAdapter, "send", side_effect=AssertionError("transport used")
        ):
            resp = wrapped.get(
                url + "permanent_redirect",
                headers=ONLY_IF_CACHED,
                hooks={"response": hook},
            )
        assert resp.status_code == 200
        assert resp.from_cache is True
        assert resp.url == url + "cache_60"

    def test_hook_issued_requests_reach_origin(self, url, wrapped):
        wrapped.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        inner = []

        def hook(resp, **kwargs):
            inner.append(wrapped.get(url + "counting"))
            return resp

        resp = wrapped.get(
            url + "permanent_redirect", headers=ONLY_IF_CACHED, hooks={"response": hook}
        )
        assert resp.status_code == 504
        # One hook call per hop, each issuing an ordinary request that
        # reaches the origin (the counting endpoint increments per hit).
        assert len(inner) == 2
        assert all(r.status_code == 200 and not r.from_cache for r in inner)
        bodies = [r.content for r in inner]
        assert len(set(bodies)) == 2  # distinct hit counters

    def test_concurrent_ordinary_requests_reach_origin(self, url, wrapped):
        wrapped.get(url + "permanent_redirect_cacheable")  # prime
        errors = []

        def cache_only():
            try:
                for _ in range(10):
                    resp = wrapped.get(
                        url + "permanent_redirect_cacheable", headers=ONLY_IF_CACHED
                    )
                    assert resp.status_code == 200 and resp.from_cache
            except Exception as e:  # pragma: no cover - failure reporting
                errors.append(e)

        def ordinary():
            try:
                for _ in range(10):
                    resp = wrapped.get(url + "counting")
                    assert resp.status_code == 200 and not resp.from_cache
            except Exception as e:  # pragma: no cover - failure reporting
                errors.append(e)

        threads = [threading.Thread(target=cache_only) for _ in range(3)]
        threads += [threading.Thread(target=ordinary) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors


class TestDoubleWrap:
    def test_wrapping_twice_does_not_double_hook(self, url):
        sess = CacheControl(requests.Session())
        CacheControl(sess)  # second wrap must not stack the send hooks
        sess.get(url + "permanent_redirect", allow_redirects=False)  # prime 301
        calls = []

        def hook(resp, **kwargs):
            calls.append(resp.status_code)
            return resp

        resp = sess.get(
            url + "permanent_redirect", headers=ONLY_IF_CACHED, hooks={"response": hook}
        )
        assert resp.status_code == 504
        assert calls == [301, 504]
        sess.close()


class TestMissResponseUnit:
    def test_attributes(self, url):
        request = requests.Request("GET", url + "x").prepare()
        resp = cache_only_miss_response(request)
        assert resp.status_code == 504
        assert resp.from_cache is False
        assert resp.request is request
        assert resp.url == request.url
        assert resp.content == b""
        assert resp.text == ""
        assert list(resp.iter_content()) == []
        assert resp.raw.read() == b""
        assert not resp.is_redirect
        resp.close()  # must not raise
