# SPDX-FileCopyrightText: 2026 CacheControl contributors
#
# SPDX-License-Identifier: Apache-2.0

"""
Helper script for ``tests/test_range_cache.py``.

Runs in a separate Python process to prove that a ``cache_ranges=True``
``SeparateBodyFileCache`` directory shared by several processes exposes
atomic fragment publication, authenticated assembly hits and invalidation.

Usage::

    python range_process_worker.py epoch  <dir> <key_hex> <url>
    python range_process_worker.py lookup <dir> <key_hex> <url> <etag> <a> <b>
    python range_process_worker.py clear  <dir> <key_hex> <url>
    python range_process_worker.py store  <dir> <key_hex> <url> <etag> \
        <a> <b> <total> <expires_at> <body_hex> [fetch_epoch]

The ``url`` argument is the absolute resource URL; it is normalized exactly
like ``CacheController.cache_url``.
"""

from __future__ import annotations

import sys

from cachecontrol.caches import SeparateBodyFileCache
from cachecontrol.controller import CacheController
from cachecontrol.ranges import RangeRequest


def main(argv: list[str]) -> int:
    mode = argv[1]
    directory = argv[2]
    key = bytes.fromhex(argv[3])
    cache = SeparateBodyFileCache(directory, integrity_key=key, cache_ranges=True)

    if mode == "epoch":
        print(cache.begin_range_fetch(CacheController.cache_url(argv[4])))
        return 0

    if mode == "clear":
        cache.clear_range_segments(CacheController.cache_url(argv[4]))
        print("CLEARED")
        return 0

    if mode == "lookup":
        url, etag = argv[4], argv[5]
        start, end = int(argv[6]), int(argv[7])
        cache_url = CacheController.cache_url(url)
        hit = cache.lookup_range(
            cache_url, RangeRequest(start=start, end=end, etag=etag)
        )
        if hit is None:
            print("MISS")
            return 0
        body = hit.reader.read()
        hit.reader.close()
        print(f"HIT {hit.total} {body.hex()}")
        return 0

    if mode == "store":
        url, etag = argv[4], argv[5]
        start, end, total = int(argv[6]), int(argv[7]), int(argv[8])
        expires_at = float(argv[9])
        body = bytes.fromhex(argv[10])
        fetch_epoch = int(argv[11]) if len(argv) > 11 else None

        cache_url = CacheController.cache_url(url)
        request = RangeRequest(start=start, end=end, etag=etag)
        outcome = cache.store_range_segment(
            cache_url,
            request,
            start=start,
            end=end,
            total=total,
            expires_at=expires_at,
            body=body,
            fetch_epoch=fetch_epoch,
        )
        print(outcome)
        return 0

    print(f"unknown mode: {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
