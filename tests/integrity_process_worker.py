# SPDX-FileCopyrightText: 2025 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Helper script for ``test_integrity_cache.py``.

Runs in a separate Python process to prove that an integrity-protected
``SeparateBodyFileCache`` directory written by one process is readable and
authenticated by another process sharing the same 32-byte key.

Usage:
    python integrity_process_worker.py <cache_dir> <key_hex> <cache_key>
"""

from __future__ import annotations

import sys
import time

from cachecontrol.caches import SeparateBodyFileCache
from cachecontrol.controller import CacheController
from tests.utils import DummyRequest, DummyResponse


def main(argv: list[str]) -> int:
    directory, key_hex, cache_key = argv[1:4]
    key = bytes.fromhex(key_hex)

    cache = SeparateBodyFileCache(directory, integrity_key=key)
    controller = CacheController(cache)

    request = DummyRequest(cache_key, {})
    response = DummyResponse(
        200,
        {
            "ETag": '"subprocess-etag"',
            "Date": time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
            "Cache-Control": "max-age=5000",
        },
    )
    controller._cache_set(
        CacheController.cache_url(cache_key),
        request,
        response,
        b"written-by-subprocess",
    )
    cache.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
