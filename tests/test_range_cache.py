# SPDX-FileCopyrightText: 2026 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Tests for resumable-download byte-range fragment caching.

``SeparateBodyFileCache(..., integrity_key=key, cache_ranges=True)`` lets a
``CacheControl`` session store fully read, authenticated ``206`` fragments and
assemble any requested ``bytes=A-B`` interval from verified, unexpired
fragments sharing the normalized URL, ETag and total length.

The tests use a self-contained threaded HTTP fixture (the same streaming
fixture style as ``test_integrity_cache.py``), the repository's
``SeparateBodyFileCache``, and a subprocess worker to prove shared-directory
atomicity across processes.
"""

from __future__ import annotations

import gzip
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from cachecontrol import CacheControl, CacheController
from cachecontrol.caches import SeparateBodyFileCache
from cachecontrol.ranges import (
    RangeRequest,
    parse_range_request,
    validate_range_response,
)

KEY = b"0" * 32  # deterministic 32-byte key

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKER = Path(__file__).parent / "range_process_worker.py"

# A deterministic 16 KiB representation.
TOTAL = 4 * 4096
BODY = bytes((i * 7 + 3) % 256 for i in range(TOTAL))
ETAG = '"range-etag-v1"'

EXPIRE_TOTAL = 2000
EXPIRE_BODY = bytes((i * 13 + 1) % 256 for i in range(EXPIRE_TOTAL))
EXPIRE_ETAG = '"expire-etag"'

BLOCK_TOTAL = 200
BLOCK_RESOURCE = bytes((i + 1) % 256 for i in range(BLOCK_TOTAL))
BLOCK_BODY = BLOCK_RESOURCE[:100]  # bytes 0-99
BLOCK_ETAG = '"block-etag"'

FLIP_TOTAL = 1000
FLIP_ETAG = '"flip-etag"'

_RANGE_HEADER_RE = re.compile(r"^bytes=(\d+)-(\d+)$")


# ---------------------------------------------------------------------------
# Fixture server
# ---------------------------------------------------------------------------


def make_server_state() -> dict:
    return {
        "requests": [],
        "counts": {},
        "block": False,
        "entered": threading.Event(),
        "release": threading.Event(),
        "flip_version": 1,
    }


class RangeHandler(BaseHTTPRequestHandler):
    """Threaded server implementing the range endpoints exercised by tests."""

    def log_message(self, *args: object) -> None:
        pass

    def _record(self) -> None:
        state = self.server.state  # type: ignore[attr-defined]
        state["requests"].append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
        )
        counts = state["counts"]
        counts[self.path] = counts.get(self.path, 0) + 1

    def _send(
        self,
        status: int,
        headers: dict[str, str],
        body: bytes = b"",
    ) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _serve_resource(
        self,
        state: dict,
        *,
        max_age: int = 60,
        etag: str = ETAG,
        body: bytes = BODY,
        total: int = TOTAL,
    ) -> None:
        range_value = self.headers.get("Range", "")
        if_range = self.headers.get("If-Range")
        match = _RANGE_HEADER_RE.match(range_value.strip())

        if match is not None and if_range == etag:
            start = int(match.group(1))
            end = int(match.group(2))
            if 0 <= start <= end and end < total:
                chunk = body[start : end + 1]
                self._send(
                    206,
                    {
                        "ETag": etag,
                        "Content-Range": f"bytes {start}-{end}/{total}",
                        "Cache-Control": f"public, max-age={max_age}",
                        "Accept-Ranges": "bytes",
                        "Content-Type": "application/octet-stream",
                    },
                    chunk,
                )
                return

        # A non-range (or unrecognised) request gets the complete resource.
        self._send(
            200,
            {
                "ETag": etag,
                "Cache-Control": f"public, max-age={max_age}",
                "Content-Type": "application/octet-stream",
            },
            body,
        )

    def _handle_block(self, state: dict) -> None:
        if state["block"]:
            state["entered"].set()
            if not state["release"].wait(20):
                raise RuntimeError("blocked range request timed out")
        self._send(
            206,
            {
                "ETag": BLOCK_ETAG,
                "Content-Range": f"bytes 0-99/{BLOCK_TOTAL}",
                "Cache-Control": "public, max-age=60",
            },
            BLOCK_BODY,
        )

    def _handle_bad(self, kind: str) -> None:
        # Every bad endpoint is targeted by `Range: bytes=0-49` + If-Range
        # ETAG and otherwise returns a perfectly valid 50-byte 206.
        base_cr = f"bytes 0-49/{TOTAL}"
        if kind == "no-public":
            headers = {
                "ETag": ETAG,
                "Content-Range": base_cr,
                "Cache-Control": "max-age=60",
            }
            self._send(206, headers, BODY[0:50])
        elif kind == "max-age-zero":
            headers = {
                "ETag": ETAG,
                "Content-Range": base_cr,
                "Cache-Control": "public, max-age=0",
            }
            self._send(206, headers, BODY[0:50])
        elif kind == "max-age-text":
            headers = {
                "ETag": ETAG,
                "Content-Range": base_cr,
                "Cache-Control": "public, max-age=soon",
            }
            self._send(206, headers, BODY[0:50])
        elif kind == "vary":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": base_cr,
                    "Cache-Control": "public, max-age=60",
                    "Vary": "Accept",
                },
                BODY[0:50],
            )
        elif kind == "set-cookie":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": base_cr,
                    "Cache-Control": "public, max-age=60",
                    "Set-Cookie": "session=must-not-cache",
                },
                BODY[0:50],
            )
        elif kind == "content-encoding":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": base_cr,
                    "Cache-Control": "public, max-age=60",
                    "Content-Encoding": "gzip",
                },
                gzip.compress(BODY[0:50]),
            )
        elif kind == "etag-mismatch":
            self._send(
                206,
                {
                    "ETag": '"a-different-etag"',
                    "Content-Range": base_cr,
                    "Cache-Control": "public, max-age=60",
                },
                BODY[0:50],
            )
        elif kind == "cr-range":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": f"bytes 0-99/{TOTAL}",
                    "Cache-Control": "public, max-age=60",
                },
                BODY[0:100],
            )
        elif kind == "cr-total":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": "bytes 0-49/49",
                    "Cache-Control": "public, max-age=60",
                },
                BODY[0:50],
            )
        elif kind == "short-body":
            self._send(
                206,
                {
                    "ETag": ETAG,
                    "Content-Range": base_cr,
                    "Cache-Control": "public, max-age=60",
                },
                BODY[0:40],
            )
        else:
            self._send(404, {}, b"not found")

    def _handle_flip(self, state: dict, range_value: str, if_range: str | None) -> None:
        version = state["flip_version"]
        state["flip_version"] += 1
        # A different (but valid) representation on every origin response.
        resource = bytes((i + version * 37) % 256 for i in range(FLIP_TOTAL))
        match = _RANGE_HEADER_RE.match(range_value.strip())
        if match is None or if_range != FLIP_ETAG:
            self._send(200, {"ETag": FLIP_ETAG}, resource)
            return
        start = int(match.group(1))
        end = int(match.group(2))
        chunk = resource[start : end + 1]
        self._send(
            206,
            {
                "ETag": FLIP_ETAG,
                "Content-Range": f"bytes {start}-{end}/{FLIP_TOTAL}",
                "Cache-Control": "public, max-age=60",
            },
            chunk,
        )

    def do_GET(self) -> None:
        self._record()
        state = self.server.state  # type: ignore[attr-defined]
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/range/resource":
            self._serve_resource(state)
        elif path == "/range/expire":
            max_age = int(parse_qs(parsed.query).get("m", ["1"])[0])
            self._serve_resource(
                state,
                max_age=max_age,
                etag=EXPIRE_ETAG,
                body=EXPIRE_BODY,
                total=EXPIRE_TOTAL,
            )
        elif path == "/range/block":
            self._handle_block(state)
        elif path.startswith("/range/bad/"):
            self._handle_bad(path.rsplit("/", 1)[-1])
        elif path == "/range/flip":
            self._handle_flip(
                state, self.headers.get("Range", ""), self.headers.get("If-Range")
            )
        else:
            self._send(404, {}, b"not found")

    def do_PUT(self) -> None:
        self._mutate()

    def do_PATCH(self) -> None:
        self._mutate()

    def do_DELETE(self) -> None:
        self._mutate()

    def _mutate(self) -> None:
        self._record()
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)
        self._send(200, {"Content-Type": "text/plain"}, b"ok")


@pytest.fixture()
def range_server():
    state = make_server_state()
    server = ThreadingHTTPServer(("127.0.0.1", 0), RangeHandler)
    server.state = state  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, state
    finally:
        state["release"].set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


def server_url(server: ThreadingHTTPServer, path: str) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}{path}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_range_session(
    tmp_path: Path,
    key: bytes | None = KEY,
    *,
    cache_ranges: bool = True,
    name: str = "range-cache",
):
    directory = str(tmp_path / name)
    cache = SeparateBodyFileCache(
        directory, integrity_key=key, cache_ranges=cache_ranges
    )
    sess = CacheControl(requests.Session(), cache=cache)
    return sess, cache


def range_headers(start: int, end: int, etag: str = ETAG) -> dict[str, str]:
    return {"Range": f"bytes={start}-{end}", "If-Range": etag}


def range_seg_files(cache: SeparateBodyFileCache, url: str) -> list[Path]:
    cache_url = CacheController.cache_url(url)
    group = cache._range_group_dir(cache_url)  # noqa: SLF001 - test white-box
    return sorted(group.rglob("*.seg")) if group.exists() else []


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


def run_worker(*args: str) -> str:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(WORKER), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def seed_fragments(
    cache: SeparateBodyFileCache,
    url: str,
    pieces,
    etag: str = ETAG,
    total: int = TOTAL,
    body: bytes = BODY,
):
    """Store verified fragments directly through the cache layer."""
    cache_url = CacheController.cache_url(url)
    for start, end in pieces:
        cache.store_range_segment(
            cache_url,
            RangeRequest(start=start, end=end, etag=etag),
            start=start,
            end=end,
            total=total,
            expires_at=time.time() + 3600,
            body=body[start : end + 1],
        )


# ---------------------------------------------------------------------------
# Construction / option validation
# ---------------------------------------------------------------------------


class TestRangeConfiguration:
    def test_default_disabled(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), integrity_key=KEY)
        assert cache.cache_ranges is False
        assert cache.begin_range_fetch("http://example.com/") == 0

    def test_explicit_false_without_key(self, tmp_path):
        cache = SeparateBodyFileCache(str(tmp_path), cache_ranges=False)
        assert cache.cache_ranges is False

    def test_enabled_requires_key(self, tmp_path):
        with pytest.raises(ValueError, match="cache_ranges=True"):
            SeparateBodyFileCache(str(tmp_path), cache_ranges=True)

    @pytest.mark.parametrize("value", [1, 0, None, "true", "yes", [], object()])
    def test_non_bool_raises(self, tmp_path, value):
        with pytest.raises(ValueError, match="cache_ranges must be a bool"):
            SeparateBodyFileCache(
                str(tmp_path),
                integrity_key=KEY,
                cache_ranges=value,  # type: ignore[arg-type]
            )

    def test_enabled_with_key(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path), integrity_key=secrets.token_bytes(32), cache_ranges=True
        )
        assert cache.cache_ranges is True
        assert cache.integrity_key is not None

    def test_disabled_default_keeps_range_requests_uncached(
        self, range_server, tmp_path
    ):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path, cache_ranges=False, name="legacy")
        try:
            r1 = sess.get(url, headers=range_headers(0, 99))
            assert r1.status_code == 206
            assert not r1.from_cache
            r2 = sess.get(url, headers=range_headers(0, 99))
            assert r2.status_code == 206
            assert not r2.from_cache
            assert state["counts"]["/range/resource"] == 2
            assert range_seg_files(cache, url) == []
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Request grammar / eligibility
# ---------------------------------------------------------------------------


class TestRangeRequestParsing:
    @pytest.mark.parametrize(
        "headers",
        [
            {"Range": "bytes=0-99", "If-Range": ETAG},
            {"range": "bytes=10-20", "if-range": '"x"'},
            {"Range": "bytes=0-0", "If-Range": '"a"'},
        ],
    )
    def test_accepted_shapes(self, headers):
        info = parse_range_request(CaseInsensitiveDict(headers))
        assert info is not None
        assert 0 <= info.start <= info.end

    @pytest.mark.parametrize(
        "headers",
        [
            {"Range": "bytes=0-"},
            {"Range": "bytes=-100"},
            {"Range": "bytes=0-99,100-199", "If-Range": ETAG},
            {"Range": "bytes=50-10", "If-Range": ETAG},
            {"Range": "bytes=0-99"},
            {"Range": "bytes=0-99", "If-Range": "Mon, 01 Jan 2024 00:00:00 GMT"},
            {"Range": "bytes=0-99", "If-Range": "not-an-etag"},
            {"Range": "bytes=0-99", "If-Range": '""'},
            {"Range": "bytes=0-99", "If-Range": 'W/"weak"'},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Authorization": "Bearer x"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Cookie": "a=b"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Cache-Control": "no-cache"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-None-Match": ETAG},
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-Modified-Since": "x"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-Match": ETAG},
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-Unmodified-Since": "x"},
        ],
    )
    def test_rejected_shapes(self, headers):
        assert parse_range_request(CaseInsensitiveDict(headers)) is None


class TestRangeRequestOverHttp:
    @pytest.mark.parametrize(
        "extra_headers",
        [
            {"Range": "bytes=0-"},
            {"Range": "bytes=-100"},
            {"Range": "bytes=0-99,100-199", "If-Range": ETAG},
            {"Range": "bytes=50-10", "If-Range": ETAG},
            {"Range": "bytes=0-99"},
            {"Range": "bytes=0-99", "If-Range": "not-an-etag"},
            {"Range": "bytes=0-99", "If-Range": '""'},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Authorization": "Bearer secret"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Cookie": "session=abc"},
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-None-Match": '"old"'},
            {
                "Range": "bytes=0-99",
                "If-Range": ETAG,
                "If-Modified-Since": "Mon, 01 Jan 2024 00:00:00 GMT",
            },
            {"Range": "bytes=0-99", "If-Range": ETAG, "If-Match": ETAG},
            {"Range": "bytes=0-99", "If-Range": ETAG, "Cache-Control": "no-cache"},
        ],
    )
    def test_ineligible_request_goes_origin_and_stores_nothing(
        self, range_server, tmp_path, extra_headers
    ):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        try:
            response = sess.get(url, headers=extra_headers)
            # The origin response is delivered regardless of eligibility.
            assert response.status_code in (200, 206)
            assert response.from_cache is False
            # Nothing was written to the fragment store.
            assert range_seg_files(cache, url) == []

            # The request headers reached the origin unchanged.
            recorded = state["requests"][-1]["headers"]
            for name, value in extra_headers.items():
                assert recorded[name.lower()] == value
        finally:
            sess.close()

    def test_eligible_request_preserves_headers_on_origin(self, range_server, tmp_path):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, _cache = make_range_session(tmp_path)
        try:
            headers = range_headers(0, 99)
            headers["X-Custom"] = "keep-me"
            r = sess.get(url, headers=headers)
            assert r.status_code == 206
            recorded = state["requests"][-1]["headers"]
            assert recorded["range"] == "bytes=0-99"
            assert recorded["if-range"] == ETAG
            assert recorded["x-custom"] == "keep-me"
            assert "if-none-match" not in recorded
            assert "if-modified-since" not in recorded
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Response validation
# ---------------------------------------------------------------------------


class TestRangeResponseValidation:
    def _valid_headers(self, **overrides) -> CaseInsensitiveDict:
        headers = {
            "ETag": ETAG,
            "Content-Range": f"bytes 0-49/{TOTAL}",
            "Cache-Control": "public, max-age=60",
        }
        headers.update(overrides)
        return CaseInsensitiveDict(headers)

    def test_valid_spec(self):
        info = RangeRequest(0, 49, ETAG)
        spec = validate_range_response(info, self._valid_headers(), body_length=50)
        assert spec is not None
        assert spec.start == 0 and spec.end == 49
        assert spec.total == TOTAL and spec.max_age == 60

    @pytest.mark.parametrize(
        "headers,length,status",
        [
            ({"ETag": '"other"'}, 50, 206),
            ({"Content-Range": f"bytes 0-49/{TOTAL}"}, 40, 206),
            ({"Content-Range": f"bytes 0-99/{TOTAL}"}, 100, 206),
            ({"Content-Range": "bytes 0-49/49"}, 50, 206),
            ({"Content-Range": "bytes 0-49"}, 50, 206),
            ({"Cache-Control": "max-age=60"}, 50, 206),
            ({"Cache-Control": "public, max-age=0"}, 50, 206),
            ({"Cache-Control": "public, max-age=-5"}, 50, 206),
            ({"Cache-Control": "public, max-age=abc"}, 50, 206),
            ({"Vary": "Accept"}, 50, 206),
            ({"Set-Cookie": "x=1"}, 50, 206),
            ({"Content-Encoding": "gzip"}, 50, 206),
            ({}, 50, 200),
        ],
    )
    def test_invalid_responses_rejected(self, headers, length, status):
        merged = self._valid_headers()
        merged.update(headers)
        info = RangeRequest(0, 49, ETAG)
        assert validate_range_response(info, merged, length, status=status) is None

    @pytest.mark.parametrize(
        "kind",
        [
            "no-public",
            "max-age-zero",
            "max-age-text",
            "vary",
            "set-cookie",
            "content-encoding",
            "etag-mismatch",
            "cr-range",
            "cr-total",
            "short-body",
        ],
    )
    def test_bad_206_is_delivered_but_not_stored(self, range_server, tmp_path, kind):
        server, _state = range_server
        url = server_url(server, f"/range/bad/{kind}")
        sess, cache = make_range_session(tmp_path)
        try:
            r = sess.get(url, headers=range_headers(0, 49))
            assert r.status_code == 206
            assert r.from_cache is False
            assert range_seg_files(cache, url) == []
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# End-to-end assembly
# ---------------------------------------------------------------------------


class TestRangeAssemblyEndToEnd:
    def test_fragments_accumulate_and_assemble_any_interval(
        self, range_server, tmp_path
    ):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        try:
            # Three fetched fragments, the third overlapping the second by
            # 192 consistent bytes.
            r1 = sess.get(url, headers=range_headers(0, 4095))
            assert r1.status_code == 206 and not r1.from_cache
            assert r1.content == BODY[0:4096]

            r2 = sess.get(url, headers=range_headers(4096, 8191))
            assert r2.content == BODY[4096:8192]

            r3 = sess.get(url, headers=range_headers(8000, 12000))
            assert r3.content == BODY[8000:12001]

            assert len(range_seg_files(cache, url)) == 3
            origin_calls = state["counts"]["/range/resource"]
            assert origin_calls == 3

            # A request spanning all three fragments is assembled from cache.
            wide = sess.get(url, headers=range_headers(0, 12000))
            assert wide.status_code == 206
            assert wide.from_cache is True
            assert wide.headers["ETag"] == ETAG
            assert wide.headers["Content-Range"] == f"bytes 0-12000/{TOTAL}"
            assert wide.headers["Content-Length"] == "12001"
            assert wide.content == BODY[0:12001]
            assert state["counts"]["/range/resource"] == origin_calls

            # A sub-interval crossing the overlap seam is assembled too.
            mid = sess.get(url, headers=range_headers(5000, 9000))
            assert mid.from_cache is True
            assert mid.status_code == 206
            assert mid.headers["Content-Range"] == f"bytes 5000-9000/{TOTAL}"
            assert mid.headers["Content-Length"] == "4001"
            assert mid.content == BODY[5000:9001]
            assert state["counts"]["/range/resource"] == origin_calls

            # An uncovered interval misses, is fetched and stored; the repeat
            # is served from the assembled fragment set.
            gap = sess.get(url, headers=range_headers(15000, 16000))
            assert not gap.from_cache
            assert gap.content == BODY[15000:16001]
            assert state["counts"]["/range/resource"] == origin_calls + 1

            gap_retry = sess.get(url, headers=range_headers(15000, 16000))
            assert gap_retry.from_cache is True
            assert gap_retry.content == BODY[15000:16001]
        finally:
            sess.close()

    def test_single_fragment_hit_has_correct_headers(self, range_server, tmp_path):
        server, _state = range_server
        url = server_url(server, "/range/resource")
        sess, _cache = make_range_session(tmp_path)
        try:
            first = sess.get(url, headers=range_headers(100, 199))
            assert not first.from_cache
            second = sess.get(url, headers=range_headers(100, 199))
            assert second.from_cache is True
            assert second.status_code == 206
            assert second.headers["ETag"] == ETAG
            assert second.headers["Content-Range"] == f"bytes 100-199/{TOTAL}"
            assert second.headers["Content-Length"] == "100"
            assert second.content == BODY[100:200]
        finally:
            sess.close()

    def test_wrong_etag_does_not_use_fragments(self, range_server, tmp_path):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, _cache = make_range_session(tmp_path)
        try:
            assert sess.get(url, headers=range_headers(0, 99)).content == BODY[0:100]

            # A different If-Range ETag cannot match the stored ETag group;
            # the server answers 200 (its If-Range does not match), which is
            # delivered as-is.
            other = sess.get(
                url, headers={"Range": "bytes=0-99", "If-Range": '"other-etag"'}
            )
            assert other.status_code == 200
            assert not other.from_cache
            assert state["counts"]["/range/resource"] == 2
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------


class TestRangeExpiry:
    def test_fragments_expire_m_after_completion(self, range_server, tmp_path):
        server, _state = range_server
        url = server_url(server, "/range/expire?m=1")
        sess, cache = make_range_session(tmp_path)
        cache_url = CacheController.cache_url(url)
        try:
            r1 = sess.get(url, headers=range_headers(0, 99, etag=EXPIRE_ETAG))
            assert r1.content == EXPIRE_BODY[0:100]
            r2 = sess.get(url, headers=range_headers(100, 199, etag=EXPIRE_ETAG))
            assert r2.content == EXPIRE_BODY[100:200]

            # Fresh assembly works immediately.
            hit = sess.get(url, headers=range_headers(0, 199, etag=EXPIRE_ETAG))
            assert hit.from_cache is True
            assert hit.content == EXPIRE_BODY[0:200]

            # Wait for the one-second max-age lifetime to elapse.
            time.sleep(1.2)

            expired = cache.lookup_range(cache_url, RangeRequest(0, 199, EXPIRE_ETAG))
            assert expired is None

            refetched = sess.get(url, headers=range_headers(0, 199, etag=EXPIRE_ETAG))
            assert not refetched.from_cache
            assert refetched.status_code == 206
            assert refetched.content == EXPIRE_BODY[0:200]

            again = sess.get(url, headers=range_headers(0, 199, etag=EXPIRE_ETAG))
            assert again.from_cache is True
            assert again.content == EXPIRE_BODY[0:200]
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Conflict detection
# ---------------------------------------------------------------------------


class TestRangeConflictRules:
    def test_consistent_overlap_merges(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path / "c"), integrity_key=KEY, cache_ranges=True
        )
        url = "http://example.com/conflict"
        seed_fragments(cache, url, [(0, 99)], total=200, body=BODY)

        outcome = cache.store_range_segment(
            CacheController.cache_url(url),
            RangeRequest(50, 149, ETAG),
            start=50,
            end=149,
            total=200,
            expires_at=time.time() + 3600,
            body=BODY[50:150],
        )
        assert outcome == "stored"

        hit = cache.lookup_range(
            CacheController.cache_url(url), RangeRequest(0, 149, ETAG)
        )
        assert hit is not None
        assert hit.reader.read() == BODY[0:150]
        hit.reader.close()

    def test_different_total_clears_group_and_discards_new(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path / "c"), integrity_key=KEY, cache_ranges=True
        )
        url = "http://example.com/conflict"
        cache_url = CacheController.cache_url(url)
        seed_fragments(cache, url, [(0, 99)], total=200, body=BODY)

        outcome = cache.store_range_segment(
            cache_url,
            RangeRequest(100, 199, ETAG),
            start=100,
            end=199,
            total=300,  # different total length
            expires_at=time.time() + 3600,
            body=BODY[100:200],
        )
        assert outcome == "conflict-cleared"

        assert range_seg_files(cache, url) == []
        assert cache.lookup_range(cache_url, RangeRequest(0, 99, ETAG)) is None
        # The discarded new fragment was not published either.
        assert cache.lookup_range(cache_url, RangeRequest(100, 199, ETAG)) is None

    def test_overlapping_bytes_mismatch_clears_group(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path / "c"), integrity_key=KEY, cache_ranges=True
        )
        url = "http://example.com/conflict"
        cache_url = CacheController.cache_url(url)
        seed_fragments(cache, url, [(0, 99)], total=200, body=BODY)

        conflicting = bytes((i * 3 + 9) % 256 for i in range(100))
        outcome = cache.store_range_segment(
            cache_url,
            RangeRequest(50, 149, ETAG),
            start=50,
            end=149,
            total=200,
            expires_at=time.time() + 3600,
            body=conflicting,  # overlap [50,99] disagrees with BODY
        )
        assert outcome == "conflict-cleared"
        assert range_seg_files(cache, url) == []

    def test_expired_sibling_does_not_trigger_conflict(self, tmp_path):
        cache = SeparateBodyFileCache(
            str(tmp_path / "c"), integrity_key=KEY, cache_ranges=True
        )
        url = "http://example.com/conflict"
        cache_url = CacheController.cache_url(url)

        # An expired fragment with a different total length.
        cache.store_range_segment(
            cache_url,
            RangeRequest(0, 99, ETAG),
            start=0,
            end=99,
            total=200,
            expires_at=time.time() - 1,
            body=BODY[0:100],
        )
        # New fragment with a different total must be accepted because the
        # expired sibling is not a usable verified fragment.
        outcome = cache.store_range_segment(
            cache_url,
            RangeRequest(100, 199, ETAG),
            start=100,
            end=199,
            total=300,
            expires_at=time.time() + 3600,
            body=BODY[100:200],
        )
        assert outcome == "stored"
        hit = cache.lookup_range(cache_url, RangeRequest(100, 199, ETAG))
        assert hit is not None
        assert hit.reader.read() == BODY[100:200]
        hit.reader.close()

    def test_tampered_sibling_is_ignored_for_conflict(self, tmp_path):
        directory = str(tmp_path / "c")
        cache = SeparateBodyFileCache(directory, integrity_key=KEY, cache_ranges=True)
        url = "http://example.com/conflict"
        cache_url = CacheController.cache_url(url)
        seed_fragments(cache, url, [(0, 99)], total=200, body=BODY)

        seg_root = cache._range_group_dir(cache_url) / "etags"  # noqa: SLF001
        assert seg_root.exists()
        etag_dir = cache._range_etag_dir(  # noqa: SLF001
            cache._range_group_dir(cache_url), ETAG
        )
        body_path = etag_dir / "0-99.body"
        with open(body_path, "r+b") as fh:
            fh.seek(10)
            fh.write(b"\xff")

        outcome = cache.store_range_segment(
            cache_url,
            RangeRequest(100, 199, ETAG),
            start=100,
            end=199,
            total=200,
            expires_at=time.time() + 3600,
            body=BODY[100:200],
        )
        assert outcome == "stored"
        # The tampered segment is never served.
        assert cache.lookup_range(cache_url, RangeRequest(0, 99, ETAG)) is None

    def test_misbehaving_origin_conflict_clears_group_over_http(
        self, range_server, tmp_path
    ):
        server, state = range_server
        url = server_url(server, "/range/flip")
        sess, cache = make_range_session(tmp_path)
        cache_url = CacheController.cache_url(url)
        try:
            # First fragment [0,99] from origin generation 1.
            r1 = sess.get(url, headers=range_headers(0, 99, etag=FLIP_ETAG))
            assert r1.status_code == 206 and not r1.from_cache

            # A second, partially overlapping range is not covered by the
            # first fragment, so it goes to origin and gets generation 2
            # bytes.  The overlap [50,99] disagrees with the verified sibling
            # -> the group is cleared and the new fragment discarded.  The
            # raw 206 is still delivered to the caller.
            r2 = sess.get(url, headers=range_headers(50, 149, etag=FLIP_ETAG))
            assert r2.status_code == 206
            assert not r2.from_cache
            assert len(r2.content) == 100
            assert range_seg_files(cache, url) == []
            assert cache.lookup_range(cache_url, RangeRequest(0, 99, FLIP_ETAG)) is None
            assert (
                cache.lookup_range(cache_url, RangeRequest(50, 149, FLIP_ETAG)) is None
            )

            # The next overlapping fetch repopulates the (now empty) group;
            # the identical repeat is served from cache.
            r3 = sess.get(url, headers=range_headers(50, 149, etag=FLIP_ETAG))
            assert r3.status_code == 206 and not r3.from_cache
            r4 = sess.get(url, headers=range_headers(50, 149, etag=FLIP_ETAG))
            assert r4.from_cache is True
            assert r4.content == r3.content
            # r1, r2, r3 reached the origin; r4 was an assembly hit.
            assert state["counts"]["/range/flip"] == 3
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Invalidation by mutating methods + in-flight race gate
# ---------------------------------------------------------------------------


class TestRangeInvalidation:
    @pytest.mark.parametrize("method", ["put", "patch", "delete"])
    def test_mutation_clears_url_fragments(self, range_server, tmp_path, method):
        server, _state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        cache_url = CacheController.cache_url(url)
        try:
            sess.get(url, headers=range_headers(0, 4095))
            sess.get(url, headers=range_headers(4096, 8191))
            assert (
                cache.lookup_range(cache_url, RangeRequest(0, 8191, ETAG)) is not None
            )

            response = getattr(sess, method)(url, data=b"mutation")
            assert response.status_code == 200

            assert range_seg_files(cache, url) == []
            assert cache.lookup_range(cache_url, RangeRequest(0, 8191, ETAG)) is None

            refetched = sess.get(url, headers=range_headers(0, 8191))
            assert not refetched.from_cache
            assert refetched.content == BODY[0:8192]
        finally:
            sess.close()

    def test_in_flight_get_after_invalidation_is_not_stored(
        self, range_server, tmp_path
    ):
        server, state = range_server
        url = server_url(server, "/range/block")
        directory = str(tmp_path / "race-cache")

        cache_getter = SeparateBodyFileCache(
            directory, integrity_key=KEY, cache_ranges=True
        )
        sess_getter = CacheControl(requests.Session(), cache=cache_getter)

        cache_mutator = SeparateBodyFileCache(
            directory, integrity_key=KEY, cache_ranges=True
        )
        sess_mutator = CacheControl(requests.Session(), cache=cache_mutator)

        cache_url = CacheController.cache_url(url)
        state["block"] = True
        state["entered"].clear()
        state["release"].clear()

        def blocked_get():
            response = sess_getter.get(
                url, headers=range_headers(0, 99, etag=BLOCK_ETAG)
            )
            return response, response.content

        worker, result = run_in_thread(blocked_get)
        assert state["entered"].wait(10), "blocked GET never reached origin"

        # A successful mutation from another session sharing the directory
        # invalidates the URL group while the GET is still in flight.
        mutated = sess_mutator.put(url, data=b"update")
        assert mutated.status_code == 200
        assert cache_getter.begin_range_fetch(cache_url) == 1

        state["release"].set()
        worker.join(timeout=20)
        assert not worker.is_alive()
        assert "error" not in result, result.get("error")

        response, body = result["value"]
        # The origin 206 is delivered exactly as received.
        assert response.status_code == 206
        assert response.from_cache is False
        assert body == BLOCK_BODY

        # The late fragment was gated by the epoch and must not exist.
        assert range_seg_files(cache_getter, url) == []
        assert (
            cache_getter.lookup_range(cache_url, RangeRequest(0, 99, BLOCK_ETAG))
            is None
        )

        sess_getter.close()
        sess_mutator.close()
        cache_getter.close()
        cache_mutator.close()


# ---------------------------------------------------------------------------
# Streaming hits pin the bytes authenticated at hit time
# ---------------------------------------------------------------------------


class TestRangeStreamingPinning:
    def test_streamed_hit_reads_pinned_bytes_after_clear_and_write(
        self, range_server, tmp_path
    ):
        server, _state = range_server
        url = server_url(server, "/range/resource")
        directory = str(tmp_path / "stream-cache")
        cache = SeparateBodyFileCache(directory, integrity_key=KEY, cache_ranges=True)
        sess = CacheControl(requests.Session(), cache=cache)
        cache_url = CacheController.cache_url(url)
        try:
            sess.get(url, headers=range_headers(0, 4095))
            sess.get(url, headers=range_headers(4096, 8191))
            sess.get(url, headers=range_headers(8000, 12000))

            # Two streamed hits assemble the same wide interval and pin the
            # verified fragment handles at hit time.
            streamed_iter = sess.get(url, headers=range_headers(0, 12000), stream=True)
            assert streamed_iter.from_cache is True
            streamed_content = sess.get(
                url, headers=range_headers(0, 12000), stream=True
            )
            assert streamed_content.from_cache is True

            # Another cache instance sharing the directory clears the group
            # and writes a fresh fragment while both responses are unread.
            other = SeparateBodyFileCache(
                directory, integrity_key=KEY, cache_ranges=True
            )
            other.clear_range_segments(cache_url)
            other.store_range_segment(
                cache_url,
                RangeRequest(0, 99, ETAG),
                start=0,
                end=99,
                total=TOTAL,
                expires_at=time.time() + 3600,
                body=BODY[0:100],
            )
            other.close()

            chunks = b"".join(streamed_iter.iter_content(chunk_size=1024))
            assert chunks == BODY[0:12001]
            streamed_iter.close()

            assert streamed_content.content == BODY[0:12001]
            streamed_content.close()

            # The new fragment written after the clear is visible to a fresh
            # lookup, proving concurrent writes still work.
            fresh = cache.lookup_range(cache_url, RangeRequest(0, 99, ETAG))
            assert fresh is not None
            assert fresh.reader.read() == BODY[0:100]
            fresh.reader.close()
        finally:
            sess.close()
            cache.close()


# ---------------------------------------------------------------------------
# Capturing origin 206 bodies through the streaming wrapper
# ---------------------------------------------------------------------------


class TestRangeStreamCapture:
    def test_fully_consumed_streamed_206_is_stored(self, range_server, tmp_path):
        server, _state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        try:
            streamed = sess.get(
                url, headers=range_headers(200, 599), stream=True
            )
            assert streamed.status_code == 206
            assert not streamed.from_cache
            collected = b"".join(streamed.iter_content(chunk_size=128))
            streamed.close()
            assert collected == BODY[200:600]

            assert len(range_seg_files(cache, url)) == 1

            repeat = sess.get(url, headers=range_headers(200, 599))
            assert repeat.from_cache is True
            assert repeat.status_code == 206
            assert repeat.content == BODY[200:600]
        finally:
            sess.close()

    def test_unconsumed_stream_is_not_stored(self, range_server, tmp_path):
        server, _state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        try:
            streamed = sess.get(
                url, headers=range_headers(0, 99), stream=True
            )
            assert not streamed.from_cache
            # Closing without reading releases the connection; the tee
            # callback (which only fires once the body is fully collected)
            # must not publish a fragment.
            streamed.close()

            assert range_seg_files(cache, url) == []
            repeat = sess.get(url, headers=range_headers(0, 99))
            assert not repeat.from_cache
            assert repeat.content == BODY[0:100]
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Coexistence with the whole-package cache
# ---------------------------------------------------------------------------


class TestWholeCacheCoexistence:
    def test_range_bypasses_whole_entry_and_plain_get_uses_it(
        self, range_server, tmp_path
    ):
        server, state = range_server
        url = server_url(server, "/range/resource")
        sess, cache = make_range_session(tmp_path)
        try:
            # A plain GET stores the whole package under the URL key.
            full1 = sess.get(url)
            assert full1.status_code == 200
            assert not full1.from_cache
            assert full1.content == BODY

            full2 = sess.get(url)
            assert full2.from_cache is True
            assert full2.content == BODY

            # A Range GET never reads the whole-package entry; with no
            # fragments it goes to origin and stores a segment.
            ranged = sess.get(url, headers=range_headers(0, 99))
            assert ranged.status_code == 206
            assert not ranged.from_cache
            assert ranged.content == BODY[0:100]
            # Only the first plain GET and the range miss reached origin.
            assert state["counts"]["/range/resource"] == 2

            ranged_hit = sess.get(url, headers=range_headers(0, 99))
            assert ranged_hit.from_cache is True
            assert ranged_hit.content == BODY[0:100]

            # The whole-package entry still serves plain GETs.
            full3 = sess.get(url)
            assert full3.from_cache is True
            assert full3.content == BODY
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Cross-process shared directory
# ---------------------------------------------------------------------------


class TestRangeCrossProcess:
    def test_subprocess_write_lookup_clear_and_epoch_gate(self, tmp_path):
        directory = tmp_path / "shared"
        directory.mkdir()
        key_hex = KEY.hex()
        url = "http://example.com/cross-process-resource"
        cache_url = CacheController.cache_url(url)
        etag = '"cross-etag"'
        body_a = bytes((i * 5 + 2) % 256 for i in range(1024))
        body_b = bytes((i * 11 + 7) % 256 for i in range(1024))

        # Process 1 stores the first fragment.
        outcome = run_worker(
            "store",
            str(directory),
            key_hex,
            url,
            etag,
            "0",
            "1023",
            "4096",
            str(time.time() + 3600),
            body_a.hex(),
        )
        assert outcome == "stored"

        # The parent process sees and authenticates the subprocess write.
        cache = SeparateBodyFileCache(
            str(directory), integrity_key=KEY, cache_ranges=True
        )
        try:
            hit = cache.lookup_range(cache_url, RangeRequest(0, 1023, etag))
            assert hit is not None
            assert hit.reader.read() == body_a
            hit.reader.close()

            # Parent stores the adjacent fragment; a subprocess assembles both.
            assert (
                cache.store_range_segment(
                    cache_url,
                    RangeRequest(1024, 2047, etag),
                    start=1024,
                    end=2047,
                    total=4096,
                    expires_at=time.time() + 3600,
                    body=body_b,
                )
                == "stored"
            )

            output = run_worker(
                "lookup", str(directory), key_hex, url, etag, "0", "2047"
            )
            assert output.startswith("HIT 4096 ")
            assembled = bytes.fromhex(output.split(" ", 2)[2])
            assert assembled == body_a + body_b

            # A third process clears the group; both parent and worker miss.
            assert run_worker("clear", str(directory), key_hex, url) == "CLEARED"
            assert cache.lookup_range(cache_url, RangeRequest(0, 2047, etag)) is None
            assert (
                run_worker("lookup", str(directory), key_hex, url, etag, "0", "2047")
                == "MISS"
            )

            epoch = int(run_worker("epoch", str(directory), key_hex, url))
            assert epoch == 1

            # A late store carrying the pre-clear epoch is rejected durably.
            stale = run_worker(
                "store",
                str(directory),
                key_hex,
                url,
                etag,
                "0",
                "1023",
                "4096",
                str(time.time() + 3600),
                body_a.hex(),
                "0",
            )
            assert stale == "invalidated"
            assert cache.lookup_range(cache_url, RangeRequest(0, 1023, etag)) is None

            # A store carrying the current epoch is published and visible.
            fresh = run_worker(
                "store",
                str(directory),
                key_hex,
                url,
                etag,
                "0",
                "1023",
                "4096",
                str(time.time() + 3600),
                body_a.hex(),
                str(epoch),
            )
            assert fresh == "stored"
            hit = cache.lookup_range(cache_url, RangeRequest(0, 1023, etag))
            assert hit is not None
            assert hit.reader.read() == body_a
            hit.reader.close()
        finally:
            cache.close()

    def test_concurrent_threads_observe_complete_fragments(self, tmp_path):
        directory = str(tmp_path / "concurrent")
        cache_url = CacheController.cache_url("http://example.com/concurrent")
        etag = '"concurrent-etag"'
        stop = threading.Event()
        errors: list[BaseException] = []

        def writer(offset: int):
            try:
                local = SeparateBodyFileCache(
                    directory, integrity_key=KEY, cache_ranges=True
                )
                for i in range(15):
                    start = offset * 10000 + i * 100
                    body = bytes([(start + j) % 256 for j in range(100)])
                    local.store_range_segment(
                        cache_url,
                        RangeRequest(start, start + 99, etag),
                        start=start,
                        end=start + 99,
                        total=1_000_000,
                        expires_at=time.time() + 3600,
                        body=body,
                    )
                local.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def reader():
            try:
                local = SeparateBodyFileCache(
                    directory, integrity_key=KEY, cache_ranges=True
                )
                while not stop.is_set():
                    hit = local.lookup_range(cache_url, RangeRequest(0, 99, etag))
                    if hit is not None:
                        hit.reader.read()
                        hit.reader.close()
                local.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def clearer():
            try:
                local = SeparateBodyFileCache(
                    directory, integrity_key=KEY, cache_ranges=True
                )
                for _ in range(5):
                    time.sleep(0.01)
                    local.clear_range_segments(cache_url)
                local.close()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        writers = [threading.Thread(target=writer, args=(g,)) for g in range(4)]
        readers = [threading.Thread(target=reader) for _ in range(4)]
        clearer_thread = threading.Thread(target=clearer)
        for thread_ in writers + readers + [clearer_thread]:
            thread_.start()
        for thread_ in writers:
            thread_.join(timeout=30)
            assert not thread_.is_alive()
        clearer_thread.join(timeout=30)
        stop.set()
        for thread_ in readers:
            thread_.join(timeout=30)
            assert not thread_.is_alive()
        assert errors == []
