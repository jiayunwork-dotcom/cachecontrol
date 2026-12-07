# SPDX-FileCopyrightText: 2025 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Tests for the authenticated ``integrity_key`` option of
:class:`cachecontrol.caches.SeparateBodyFileCache`.

The feature lets several processes share one cache directory: entries are
HMAC-authenticated over the cache key, serialized metadata (status, headers
and Vary selection) and the raw pre-decoding body bytes, so responses modified
outside the library are ignored instead of being served.
"""

from __future__ import annotations

import gzip
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from cachecontrol import CacheControl, CacheController
from cachecontrol.caches import SeparateBodyFileCache
from cachecontrol.integrity import ENVELOPE_MAGIC, INTEGRITY_KEY_SIZE

from .utils import DummyRequest, DummyResponse

KEY = b"0" * INTEGRITY_KEY_SIZE  # deterministic 32-byte key for most tests

# Repository root (the parent of this ``tests/`` directory), used to make
# the subprocess worker import the in-tree ``cachecontrol`` and ``tests``.
REPO_ROOT = Path(__file__).resolve().parent.parent

BODY_V1 = b"VERSION-ONE-BODY-" * 20
BODY_V2 = b"VERSION-TWO-BODY-" * 20


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_session(directory: str | Path, key: bytes | None = KEY):
    cache = SeparateBodyFileCache(str(directory), integrity_key=key)
    sess = CacheControl(requests.Session(), cache=cache)
    return sess, cache


def seed_entry(
    cache: SeparateBodyFileCache,
    url: str,
    body: bytes,
    etag: str = '"v1"',
    extra_headers: dict[str, str] | None = None,
):
    """Write a fully valid serialized entry through a real controller."""
    cc = CacheController(cache)
    req = DummyRequest(url, {})
    headers = {
        "ETag": etag,
        "Date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
        "Cache-Control": "max-age=5000",
    }
    if extra_headers:
        headers.update(extra_headers)
    resp = DummyResponse(200, headers)
    cache_url = cc.cache_url(url)
    cc._cache_set(cache_url, req, resp, body)
    return cache_url


def run_in_thread(fn):
    result: dict = {}

    def target():
        try:
            result["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - surfaced to the test
            result["error"] = exc

    thread = threading.Thread(target=target)
    thread.start()
    return thread, result


class RaceHandler(BaseHTTPRequestHandler):
    """Server with an ETag endpoint that can block inside the 304 reply."""

    def log_message(self, *args):  # silence access log
        pass

    def _send(self, status, headers, body=b""):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        state = self.server.state  # type: ignore[attr-defined]

        if self.path.startswith("/etag"):
            inm = self.headers.get("If-None-Match")
            state["last_inm"] = inm
            version = state["version"]
            etag = f'"etag-v{version}"'

            if state["block"] and inm == f'"etag-v{state["block_version"]}"':
                state["entered"].set()
                if not state["release"].wait(15):
                    raise RuntimeError("timed out waiting for test release")

            if inm == etag:
                self._send(
                    304,
                    {"ETag": etag, "X-Revalidated": "yes"},
                )
            else:
                body = state["bodies"][version]
                self._send(
                    200,
                    {"ETag": etag, "X-Generation": str(version)},
                    body,
                )

        elif self.path == "/always-304":
            state["last_inm"] = self.headers.get("If-None-Match")
            self._send(304, {"ETag": '"seed-etag"', "X-Raw-304": "true"})

        elif self.path == "/gz":
            self._send(
                200,
                {
                    "Content-Encoding": "gzip",
                    "Content-Type": "text/plain",
                    "Cache-Control": "max-age=60",
                },
                state["gz_body"],
            )

        elif self.path == "/stream":
            self._send(200, {"Cache-Control": "max-age=5000"}, b"0123456789")

        else:
            self._send(404, {}, b"not found")


def race_server():
    state = {
        "version": 1,
        "bodies": {1: BODY_V1, 2: BODY_V2},
        "block": False,
        "block_version": 1,
        "entered": threading.Event(),
        "release": threading.Event(),
        "last_inm": None,
        "gz_body": gzip.compress(b"gzip-body-" * 100),
    }

    class Handler(RaceHandler):
        pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.state = state  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, thread


# ---------------------------------------------------------------------------
# Construction / option validation
# ---------------------------------------------------------------------------


class TestIntegrityKeyConfiguration:
    @pytest.mark.parametrize(
        "key",
        [
            None,
            bytes(INTEGRITY_KEY_SIZE),
            b"k" * INTEGRITY_KEY_SIZE,
            secrets.token_bytes(INTEGRITY_KEY_SIZE),
        ],
    )
    def test_valid_keys(self, tmp_path, key):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=key)
        assert cache.integrity_key == key
        cache.close()

    @pytest.mark.parametrize(
        "key",
        [
            b"",
            b"short",
            b"x" * (INTEGRITY_KEY_SIZE - 1),
            b"x" * (INTEGRITY_KEY_SIZE + 1),
            bytearray(INTEGRITY_KEY_SIZE),
            "x" * INTEGRITY_KEY_SIZE,
            memoryview(b"x" * INTEGRITY_KEY_SIZE),
            INTEGRITY_KEY_SIZE,
            0,
            object(),
        ],
    )
    def test_invalid_keys_raise_value_error(self, tmp_path, key):
        with pytest.raises(ValueError, match="integrity_key"):
            SeparateBodyFileCache(str(tmp_path), integrity_key=key)

    def test_disabled_by_default_matches_legacy(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path))
        assert cache.integrity_key is None
        # The verification entry point is a no-op when disabled.
        assert cache.load_entry("http://example.com/") is None


# ---------------------------------------------------------------------------
# Cache-layer authentication semantics
# ---------------------------------------------------------------------------


class TestIntegrityCacheAuthentication:
    def test_verified_entry_round_trip(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache, url, BODY_V1, etag='"e1"')

        entry = cache.load_entry(cache_url)
        assert entry is not None
        assert len(entry.tag) == 32
        assert entry.metadata.startswith(b"cc=4,")
        assert entry.body.read() == BODY_V1
        entry.body.close()

        # The metadata file carries the envelope magic and embedded tag.
        with open(cache._fn(cache_url), "rb") as fh:
            envelope = fh.read()
        assert envelope.startswith(ENVELOPE_MAGIC)

    def test_wrong_key_rejected(self, tmp_path):
        cache_a = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache_a, url, BODY_V1)

        cache_b = SeparateBodyFileCache(
            str(tmp_path), integrity_key=secrets.token_bytes(32)
        )
        assert cache_b.load_entry(cache_url) is None
        assert cache_b.get(cache_url) is None

    def test_tampered_body_rejected(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache, url, BODY_V1)

        with open(cache._fn(cache_url) + ".body", "wb") as fh:
            fh.write(b"tampered body")

        assert cache.load_entry(cache_url) is None

    def test_tampered_metadata_rejected(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache, url, BODY_V1)

        meta_path = cache._fn(cache_url)
        with open(meta_path, "r+b") as fh:
            fh.seek(len(ENVELOPE_MAGIC) + 10)
            byte = fh.read(1)
            fh.seek(len(ENVELOPE_MAGIC) + 10)
            fh.write(bytes([byte[0] ^ 0xFF]))

        assert cache.load_entry(cache_url) is None

    def test_missing_body_rejected(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache, url, BODY_V1)
        os.remove(cache._fn(cache_url) + ".body")

        assert cache.load_entry(cache_url) is None

    def test_entry_is_bound_to_cache_key(self, tmp_path):
        """Copying a valid entry to another cache key must not authenticate."""
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        key_a = seed_entry(cache, "http://example.com/a", BODY_V1)
        key_b = CacheController.cache_url("http://example.com/b")

        src_meta = cache._fn(key_a)
        dst_meta = cache._fn(key_b)
        os.makedirs(os.path.dirname(dst_meta), exist_ok=True)
        shutil.copyfile(src_meta, dst_meta)
        shutil.copyfile(src_meta + ".body", dst_meta + ".body")

        assert cache.load_entry(key_a) is not None
        assert cache.load_entry(key_b) is None

    def test_legacy_unauthenticated_entry_is_miss(self, tmp_path):
        directory = str(tmp_path)
        legacy = SeparateBodyFileCache(directory)  # no key
        url = "http://example.com/legacy"
        cache_url = seed_entry(legacy, url, BODY_V1)

        # The legacy metadata file is the plain cc=4 payload.
        with open(legacy._fn(cache_url), "rb") as fh:
            assert fh.read().startswith(b"cc=4,")

        protected = SeparateBodyFileCache(directory, integrity_key=KEY)
        assert protected.load_entry(cache_url) is None
        assert protected.get(cache_url) is None

    def test_header_only_update_reseals_existing_body(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        url = "http://example.com/resource"
        cache_url = seed_entry(cache, url, BODY_V1, etag='"e1"')
        tag_before = cache.load_entry(cache_url).tag
        cache.load_entry(cache_url).body.close()

        # Simulate the 304 header update: new metadata, same body.
        new_metadata = CacheController(cache).serializer.dumps(
            DummyRequest(url, {}),
            DummyResponse(200, {"ETag": '"e1"', "X-New": "header"}),
            b"",
        )
        cache.store_entry(cache_url, new_metadata, None)

        entry = cache.load_entry(cache_url)
        assert entry is not None
        assert entry.tag != tag_before
        assert entry.body.read() == BODY_V1
        entry.body.close()

    def test_direct_set_then_set_body_pair_is_authenticated(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        key = "http://example.com/direct"
        metadata = b"cc=4,deadbeef"
        cache.set(key, metadata)
        cache.set_body(key, b"direct-body")

        entry = cache.load_entry(key)
        assert entry is not None
        assert entry.metadata == metadata
        assert entry.body.read() == b"direct-body"
        entry.body.close()


# ---------------------------------------------------------------------------
# End-to-end behaviour through CacheControl
# ---------------------------------------------------------------------------


class TestIntegrityEndToEnd:
    def test_authenticated_hit_shared_between_sessions(self, url, tmp_path):
        directory = str(tmp_path / "cache")
        sess1, cache1 = make_session(directory)
        target = url + "cache_60"

        r1 = sess1.get(target)
        assert not r1.from_cache
        body1 = r1.content

        r2 = sess1.get(target)
        assert r2.from_cache
        assert r2.content == body1

        # A second process/session using the same directory and key hits the
        # authenticated entry written by the first.
        sess2, _cache2 = make_session(directory)
        r3 = sess2.get(target)
        assert r3.from_cache
        assert r3.content == body1

        key = CacheController.cache_url(target)
        assert Path(cache1._fn(key)).read_bytes().startswith(ENVELOPE_MAGIC)
        assert Path(cache1._fn(key) + ".body").read_bytes() == body1

        sess1.close()
        sess2.close()

    def test_tampered_body_counts_as_miss_and_conditional_headers_skipped(
        self, url, tmp_path
    ):
        directory = str(tmp_path / "cache")
        sess, cache = make_session(directory)
        target = url + "etag"

        r = sess.get(target)
        assert not r.from_cache
        key = CacheController.cache_url(target)

        # Outside the library: corrupt the body file in place.
        with open(cache._fn(key) + ".body", "wb") as fh:
            fh.write(b"CORRUPTED OUTSIDE LIBRARY")

        r = sess.get(target)
        assert not r.from_cache
        # No conditional header may be derived from the unverifiable entry.
        assert "If-None-Match" not in r.request.headers
        assert r.status_code == 200
        repaired_body = r.content

        # The fresh response repaired the cache; subsequent revalidation
        # serves the repaired body through the verified 304 path.
        r = sess.get(target)
        assert r.from_cache
        assert r.status_code == 200
        assert r.content == repaired_body
        sess.close()

    def test_tampered_metadata_counts_as_miss(self, url, tmp_path):
        directory = str(tmp_path / "cache")
        sess, cache = make_session(directory)
        target = url + "fixed_length"

        r = sess.get(target)
        assert not r.from_cache
        assert r.content == b"0123456789"
        key = CacheController.cache_url(target)

        meta_path = cache._fn(key)
        with open(meta_path, "r+b") as fh:
            fh.seek(len(ENVELOPE_MAGIC) + 10)
            current = fh.read(1)
            fh.seek(len(ENVELOPE_MAGIC) + 10)
            fh.write(bytes([current[0] ^ 0xFF]))

        r = sess.get(target)
        assert not r.from_cache
        assert r.content == b"0123456789"

        r = sess.get(target)
        assert r.from_cache
        assert r.content == b"0123456789"
        sess.close()

    def test_wrong_key_counts_as_miss(self, url, tmp_path):
        directory = str(tmp_path / "cache")
        sess_a, _ = make_session(directory, key=KEY)
        target = url + "fixed_length"
        r = sess_a.get(target)
        assert not r.from_cache
        assert r.content == b"0123456789"
        sess_a.close()

        sess_b, _ = make_session(directory, key=secrets.token_bytes(32))
        r = sess_b.get(target)
        assert not r.from_cache
        assert r.status_code == 200
        assert r.content == b"0123456789"
        sess_b.close()

    def test_legacy_entry_is_not_used_for_conditional_headers(self, url, tmp_path):
        directory = str(tmp_path / "cache")

        # Populate with an unprotected cache (old, unauthenticated format).
        legacy = SeparateBodyFileCache(directory)
        legacy_sess = CacheControl(requests.Session(), cache=legacy)
        target = url + "etag"
        r = legacy_sess.get(target)
        assert not r.from_cache
        assert r.request.headers.get("If-None-Match") is None
        legacy_sess.close()

        # Now a protected reader shares the directory.
        protected_sess, _protected_cache = make_session(directory)
        r = protected_sess.get(target)
        assert not r.from_cache
        assert r.status_code == 200
        assert "If-None-Match" not in r.request.headers

        # The protected fetch wrote an authenticated replacement; the next
        # revalidation succeeds through the verified 304 path.
        r = protected_sess.get(target)
        assert r.from_cache
        assert r.status_code == 200
        protected_sess.close()

    def test_vary_matching_rules_still_apply(self, url, tmp_path):
        directory = str(tmp_path / "cache")
        sess, _ = make_session(directory)
        target = url + "vary_accept"

        r1 = sess.get(target, headers={"Accept": "text/plain"})
        assert not r1.from_cache
        body1 = r1.content

        r2 = sess.get(target, headers={"Accept": "text/plain"})
        assert r2.from_cache
        assert r2.content == body1

        # Same URL, different Vary-selecting header -> miss as before.
        r3 = sess.get(target, headers={"Accept": "application/json"})
        assert not r3.from_cache
        sess.close()

    def test_streamed_hit_keeps_verified_body_after_new_version(self, url, tmp_path):
        directory = str(tmp_path / "cache")
        sess, cache = make_session(directory)
        target = url + "stream"

        seeded = sess.get(target)
        assert not seeded.from_cache
        original = seeded.content
        key = CacheController.cache_url(target)
        controller = sess.adapters["http://"].controller

        # Two streamed hits both pin the verified V1 body handle.
        streamed_iter = sess.get(target, stream=True)
        assert streamed_iter.from_cache
        streamed_content = sess.get(target, stream=True)
        assert streamed_content.from_cache

        # Another process publishes a brand-new authenticated version for
        # the same key while the streamed responses are still unread.
        replacement_metadata = controller.serializer.dumps(
            DummyRequest(target, {}),
            DummyResponse(
                200,
                {
                    "Cache-Control": "max-age=5000",
                    "Date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
                },
            ),
            b"",
        )
        cache.store_entry(key, replacement_metadata, b"NEW-VERSION-BODY")

        # iter_content() reads the bytes that were authenticated at hit time.
        chunks = b"".join(streamed_iter.iter_content(chunk_size=7))
        assert chunks == original
        streamed_iter.close()

        # Accessing .content on the other streamed response is likewise pinned.
        assert streamed_content.content == original
        streamed_content.close()

        # A fresh request now observes the new complete version.
        newer = sess.get(target)
        assert newer.from_cache
        assert newer.content == b"NEW-VERSION-BODY"
        sess.close()

    def test_gzip_raw_pre_decode_body_is_authenticated(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")
            sess, cache = make_session(directory)
            target = f"http://127.0.0.1:{server.server_address[1]}/gz"

            r = sess.get(target)
            assert r.status_code == 200
            assert r.content == b"gzip-body-" * 100

            key = CacheController.cache_url(target)
            # The authenticated body file holds the still-compressed bytes.
            assert Path(cache._fn(key) + ".body").read_bytes() == state["gz_body"]

            r2 = sess.get(target)
            assert r2.from_cache
            assert r2.content == b"gzip-body-" * 100

            # Corrupt one compressed byte -> verification fails -> miss and
            # the request is re-fetched and repaired.
            body_path = cache._fn(key) + ".body"
            with open(body_path, "r+b") as fh:
                data = fh.read()
                fh.seek(20)
                fh.write(bytes([data[20] ^ 0xFF]))

            r3 = sess.get(target)
            assert not r3.from_cache
            assert r3.content == b"gzip-body-" * 100
            sess.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)


class Test304IntegrityGate:
    def test_verified_304_updates_headers_and_returns_cached_body(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")
            sess, cache = make_session(directory)
            target = f"http://127.0.0.1:{server.server_address[1]}/etag"

            r1 = sess.get(target)
            assert r1.status_code == 200
            assert r1.content == BODY_V1

            r2 = sess.get(target)
            assert r2.status_code == 200
            assert r2.from_cache is True
            assert r2.content == BODY_V1
            assert r2.headers["X-Revalidated"] == "yes"
            assert state["last_inm"] == '"etag-v1"'

            # The update was persisted with the merged headers and same body.
            key = CacheController.cache_url(target)
            entry = cache.load_entry(key)
            assert entry is not None
            assert entry.body.read() == BODY_V1
            entry.body.close()
            sess.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

    def test_304_bails_when_version_replaced_during_wait(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")
            cache = SeparateBodyFileCache(directory, integrity_key=KEY)
            sess = CacheControl(requests.Session(), cache=cache)
            target = f"http://127.0.0.1:{server.server_address[1]}/etag"
            key = CacheController.cache_url(target)

            r1 = sess.get(target)
            assert r1.content == BODY_V1

            state["block"] = True
            state["block_version"] = 1
            state["entered"].clear()
            state["release"].clear()

            worker_thread, result = run_in_thread(lambda: sess.get(target))
            assert state["entered"].wait(10), "server never saw the conditional"

            # While the upstream 304 is pending, another process publishes
            # a complete new version for the same key.
            seed_entry(cache, target, BODY_V2, etag='"etag-v2"')

            state["release"].set()
            worker_thread.join(15)
            assert not worker_thread.is_alive()
            assert "error" not in result, result.get("error")
            r = result["value"]

            # The raw upstream 304 is returned, not the cached body.
            assert r.status_code == 304
            assert r.from_cache is False
            assert r.headers.get("X-Revalidated") == "yes"

            # The cache was not rewritten by the 304 path: V2 is current.
            entry = cache.load_entry(key)
            assert entry is not None
            assert entry.body.read() == BODY_V2
            entry.body.close()
            sess.close()
        finally:
            state["release"].set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

    def test_304_bails_when_version_deleted_during_wait(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")
            cache = SeparateBodyFileCache(directory, integrity_key=KEY)
            sess = CacheControl(requests.Session(), cache=cache)
            target = f"http://127.0.0.1:{server.server_address[1]}/etag"
            key = CacheController.cache_url(target)

            assert sess.get(target).content == BODY_V1

            state["block"] = True
            state["entered"].clear()
            state["release"].clear()
            worker_thread, result = run_in_thread(lambda: sess.get(target))
            assert state["entered"].wait(10)

            cache.delete(key)  # another process removed the entry

            state["release"].set()
            worker_thread.join(15)
            assert not worker_thread.is_alive()
            assert "error" not in result, result.get("error")
            r = result["value"]
            assert r.status_code == 304
            assert r.from_cache is False
            assert cache.load_entry(key) is None
            sess.close()
        finally:
            state["release"].set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

    def test_304_bails_when_version_tampered_during_wait(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")
            cache = SeparateBodyFileCache(directory, integrity_key=KEY)
            sess = CacheControl(requests.Session(), cache=cache)
            target = f"http://127.0.0.1:{server.server_address[1]}/etag"
            key = CacheController.cache_url(target)

            assert sess.get(target).content == BODY_V1

            state["block"] = True
            state["entered"].clear()
            state["release"].clear()
            worker_thread, result = run_in_thread(lambda: sess.get(target))
            assert state["entered"].wait(10)

            with open(cache._fn(key) + ".body", "wb") as fh:
                fh.write(b"tampered while waiting")

            state["release"].set()
            worker_thread.join(15)
            assert not worker_thread.is_alive()
            assert "error" not in result, result.get("error")
            r = result["value"]
            assert r.status_code == 304
            assert r.from_cache is False
            assert cache.load_entry(key) is None
            sess.close()
        finally:
            state["release"].set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

    def test_304_without_verified_conditional_headers_is_returned_raw(self, tmp_path):
        server, state, thread = race_server()
        try:
            directory = str(tmp_path / "cache")

            # An unauthenticated legacy entry with an ETag exists, but the
            # protected reader cannot derive conditional headers from it.
            legacy = SeparateBodyFileCache(directory)
            target = f"http://127.0.0.1:{server.server_address[1]}/always-304"
            seed_entry(legacy, target, b"legacy-body", etag='"seed-etag"')
            legacy_meta = legacy._fn(CacheController.cache_url(target))
            assert not Path(legacy_meta).read_bytes().startswith(ENVELOPE_MAGIC)

            protected, _ = make_session(directory)
            r = protected.get(target)
            assert r.status_code == 304
            assert r.from_cache is False
            assert state["last_inm"] is None
            assert r.headers.get("X-Raw-304") == "true"

            # The legacy entry was not replaced or otherwise written.
            assert not Path(legacy_meta).read_bytes().startswith(ENVELOPE_MAGIC)
            protected.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)


class TestConcurrentCacheAccess:
    def test_readers_and_writers_see_only_complete_versions(self, tmp_path):
        directory = str(tmp_path / "cache")
        key = secrets.token_bytes(32)
        cache_key = "http://example.com/concurrent-resource"
        stop = threading.Event()
        errors: list[BaseException] = []

        def writer(generation_offset: int):
            try:
                writer_cache = SeparateBodyFileCache(directory, integrity_key=key)
                for i in range(30):
                    generation = generation_offset * 1000 + i
                    writer_cache.store_entry(
                        cache_key,
                        f"metadata-{generation}".encode(),
                        f"body-{generation}".encode(),
                    )
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def reader():
            try:
                reader_cache = SeparateBodyFileCache(directory, integrity_key=key)
                while not stop.is_set():
                    entry = reader_cache.load_entry(cache_key)
                    if entry is None:
                        continue
                    try:
                        generation = int(entry.metadata.decode().split("-")[1])
                        assert entry.body.read() == f"body-{generation}".encode()
                    finally:
                        entry.body.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        writers = [threading.Thread(target=writer, args=(g,)) for g in range(4)]
        readers = [threading.Thread(target=reader) for _ in range(6)]
        for thread_ in writers + readers:
            thread_.start()
        for thread_ in writers:
            thread_.join(timeout=30)
            assert not thread_.is_alive()
        stop.set()
        for thread_ in readers:
            thread_.join(timeout=30)
            assert not thread_.is_alive()

        assert errors == []

    def test_entry_written_by_another_process_is_verified(self, tmp_path):
        directory = tmp_path / "shared"
        directory.mkdir()
        key_hex = KEY.hex()
        cache_key = "http://example.com/from-subprocess"

        worker = Path(__file__).parent / "integrity_process_worker.py"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")

        proc = subprocess.run(
            [
                sys.executable,
                str(worker),
                str(directory),
                key_hex,
                cache_key,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, proc.stderr

        cache = SeparateBodyFileCache(str(directory), integrity_key=KEY)
        entry = cache.load_entry(cache_key)
        assert entry is not None
        assert entry.body.read() == b"written-by-subprocess"
        entry.body.close()
