# SPDX-FileCopyrightText: 2026 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Demonstrate resumable-download fragment assembly with
``SeparateBodyFileCache(cache_ranges=True)``.

A small in-process HTTP server serves a deterministic 64 KiB file with
range support and the exact response headers the fragment store accepts
(ETag + ``Cache-Control: public, max-age=60``).  A downloader first fetches
fixed 4 KiB chunks; afterwards an arbitrary interval that crosses several
chunks is assembled entirely from the cached fragments.

Run with the package installed (or from a checkout with
``PYTHONPATH=.``)::

    python examples/range_resume.py
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

import requests

from cachecontrol import CacheControl
from cachecontrol.caches import SeparateBodyFileCache

TOTAL = 64 * 1024
CHUNK = 4 * 1024
ETAG = '"example-file-v1"'
BODY = bytes((i * 7 + 3) % 256 for i in range(TOTAL))


class RangeHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        range_header = self.headers.get("Range", "")
        if_range = self.headers.get("If-Range", "")
        if range_header.startswith("bytes=") and if_range == ETAG:
            start_text, end_text = range_header[len("bytes=") :].split("-", 1)
            start, end = int(start_text), int(end_text)
            chunk = BODY[start : end + 1]
            self.send_response(206)
            self.send_header("ETag", ETAG)
            self.send_header("Content-Range", f"bytes {start}-{end}/{TOTAL}")
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Cache-Control", "public, max-age=60")
            self.end_headers()
            self.wfile.write(chunk)
            return

        self.send_response(200)
        self.send_header("ETag", ETAG)
        self.send_header("Content-Length", str(TOTAL))
        self.send_header("Cache-Control", "public, max-age=60")
        self.end_headers()
        self.wfile.write(BODY)


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), RangeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/big-file.bin"

    with TemporaryDirectory(prefix="range-cache-") as cache_dir:
        cache = SeparateBodyFileCache(
            Path(cache_dir),
            integrity_key=b"0" * 32,  # use secrets.token_bytes(32) in production
            cache_ranges=True,
        )
        sess = CacheControl(requests.Session(), cache=cache)

        # Phase 1: a resumable downloader fetches fixed chunks.
        print("Fetching 4 KiB chunks from origin ...")
        for start in range(0, TOTAL, CHUNK):
            end = min(start + CHUNK - 1, TOTAL - 1)
            response = sess.get(
                url, headers={"Range": f"bytes={start}-{end}", "If-Range": ETAG}
            )
            assert response.status_code == 206
            assert response.content == BODY[start : end + 1]
        print(f"  stored {TOTAL // CHUNK} verified fragments")

        # Phase 2: request an arbitrary interval crossing chunk boundaries;
        # it is assembled from fragments without touching the origin.
        query_start, query_end = 5000, 13000
        assembled = sess.get(
            url,
            headers={
                "Range": f"bytes={query_start}-{query_end}",
                "If-Range": ETAG,
            },
        )
        print(
            "Arbitrary interval "
            f"[{query_start}, {query_end}]: "
            f"status={assembled.status_code} from_cache={assembled.from_cache} "
            f"Content-Range={assembled.headers['Content-Range']} "
            f"Content-Length={assembled.headers['Content-Length']}"
        )
        assert assembled.from_cache is True
        assert assembled.status_code == 206
        assert assembled.content == BODY[query_start : query_end + 1]
        print("  assembled bytes match the origin representation exactly")

        # A streamed hit reads the pinned fragment bytes chunk by chunk.
        streamed = sess.get(
            url,
            headers={"Range": f"bytes={query_start}-{query_end}", "If-Range": ETAG},
            stream=True,
        )
        pieces = b"".join(streamed.iter_content(chunk_size=2048))
        streamed.close()
        assert pieces == BODY[query_start : query_end + 1]
        print("  streamed hit delivered the same bytes")

        sess.close()
        cache.close()

    server.shutdown()
    server.server_close()
    thread.join(timeout=10)
    print("Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
