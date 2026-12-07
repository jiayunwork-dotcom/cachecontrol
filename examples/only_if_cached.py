# SPDX-FileCopyrightText: 2015 Eric Larson
#
# SPDX-License-Identifier: Apache-2.0

"""
Demonstrates answering requests from the cache only with the
``Cache-Control: only-if-cached`` request directive.

Run it directly to see both usage styles (wrapped session and directly
mounted adapter) against a throwaway local server:

    python examples/only_if_cached.py
"""

import threading
from wsgiref.simple_server import make_server

import requests

from cachecontrol import CacheControl, CacheControlAdapter

ONLY_IF_CACHED = {"Cache-Control": "only-if-cached"}


def app(environ, start_response):
    headers = [("Cache-Control", "max-age=60"), ("Content-Type", "text/plain")]
    start_response("200 OK", headers)
    return [b"hello from the origin\n"]


def report(label, resp):
    print(f"{label}: status={resp.status_code} from_cache={resp.from_cache}")


def main():
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%s/" % server.server_address[1]

    # Style 1: wrap the session with CacheControl().
    sess = CacheControl(requests.Session())
    report("wrapped, first request (hits origin)", sess.get(url))
    report(
        "wrapped, cache-only hit",
        sess.get(url, headers=ONLY_IF_CACHED),
    )
    report(
        "wrapped, cache-only miss -> 504",
        sess.get(url + "not-cached", headers=ONLY_IF_CACHED),
    )

    # Style 2: mount the adapter directly.
    sess2 = requests.Session()
    sess2.mount("http://", CacheControlAdapter())
    sess2.get(url)
    report("adapter, cache-only hit", sess2.get(url, headers=ONLY_IF_CACHED))
    report(
        "adapter, cache-only miss -> 504",
        sess2.get(url + "not-cached", headers=ONLY_IF_CACHED),
    )

    server.shutdown()


if __name__ == "__main__":
    main()
