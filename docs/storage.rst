..
  SPDX-FileCopyrightText: SPDX-FileCopyrightText: 2015 Eric Larson

  SPDX-License-Identifier: Apache-2.0

====================
 Storing Cache Data
====================

CacheControl comes with a few storage backends for storing your
cache'd objects.


DictCache
=========

The `DictCache` is the default cache used when no other is
provided. It is a simple threadsafe dictionary. It doesn't try to do
anything smart about deadlocks or forcing a busted cache, but it
should be reasonably safe to use.

Also, the `DictCache` does not transform the request or response
objects in anyway. Therefore it is unlikely you could persist the
entire cache to disk. The converse is that it should be very fast.


FileCache
=========

The `FileCache` is similar to the caching mechanism provided by
httplib2_. It requires `filelock`_ be installed as it prevents
multiple threads from writing to the same file at the same time.

.. note::

  Note that you can install this dependency automatically with pip
  by requesting the *filecache* extra: ::

    pip install cachecontrol[filecache]

Here is an example using the `FileCache`: ::

  import requests
  from cachecontrol import CacheControl
  from cachecontrol.caches.file_cache import FileCache

  sess = CacheControl(requests.Session(),
                      cache=FileCache('.web_cache'))


The `FileCache` supports a `forever` flag that disables deleting from
the cache. This can be helpful in debugging applications that make
many web requests that you don't want to repeat. It also can be
helpful in testing. Here is an example of how to use it: ::

  forever_cache = FileCache('.web_cache', forever=True)
  sess = CacheControl(requests.Session(), forever_cache)

SeparateBodyFileCache
=====================

This is similar to ``FileCache``, but far more memory efficient, and therefore recommended if you expect to be caching large downloads.
``FileCache`` results in memory usage that can be 2× or 3× of the downloaded file, whereas ``SeparateBodyFileCache`` should have fixed memory usage.

The body of the request is stored in a separate file than metadata, and streamed in and out.

It requires `filelock`_ be installed as it prevents multiple threads from writing to the same file at the same time.

.. note::

  You can install this dependency automatically with pip
  by requesting the *filecache* extra: ::

    pip install cachecontrol[filecache]

Here is an example of using the cache::

  import requests
  from cachecontrol import CacheControl
  from cachecontrol.caches import SeparateBodyFileCache

  sess = CacheControl(requests.Session(),
                      cache=SeparateBodyFileCache('.web_cache'))

``SeparateBodyFileCache`` supports the same options as ``FileCache``.

Verifying cache entries with an integrity key
---------------------------------------------

When several processes (or hosts sharing a directory) use the same cache
directory, a cache file may be modified by something outside of
CacheControl -- a corrupted write, a hand-edited file, or a different
program.  Pass a 32-byte ``bytes`` value as ``integrity_key`` to
``SeparateBodyFileCache`` to authenticate every entry with an HMAC-SHA256
envelope::

  import secrets

  import requests
  from cachecontrol import CacheControl
  from cachecontrol.caches import SeparateBodyFileCache

  # Generate once and distribute it to every process that shares the
  # cache directory (for example via an environment variable).
  integrity_key = secrets.token_bytes(32)

  cache = SeparateBodyFileCache('.web_cache', integrity_key=integrity_key)
  sess = CacheControl(requests.Session(), cache=cache)

The key must be exactly 32 bytes of ``bytes``.  Passing ``None`` (the
default) keeps the historical, unverified behaviour; any other non-``None``
value raises ``ValueError`` when the cache is constructed::

  SeparateBodyFileCache('.web_cache', integrity_key=b'short')
  # ValueError: integrity_key must be None or exactly 32 bytes of bytes ...

Every authenticated entry covers all of the data that determines a cache
hit:

* the cache key (the normalized request URL), so a valid entry cannot be
  moved to a different key;
* the serialized response metadata -- the status code and response headers;
* the stored ``Vary`` request-header selection, while the usual `Vary
  matching rules <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary>`_
  are unchanged;
* the raw body bytes stored in the separate ``.body`` file, i.e. the bytes
  before HTTP content decoding such as gzip decompression.

Entries that have no integrity envelope (for example entries written by an
unprotected ``SeparateBodyFileCache`` or an older version), entries signed
with a different key, incomplete entries (missing body), and entries whose
metadata or body no longer matches the authenticator are all treated as
misses.  Conditional request headers (``If-None-Match`` /
``If-Modified-Since``) are never taken from such entries, so a tampered
entry cannot drive a conditional revalidation.

Concurrency and streaming
~~~~~~~~~~~~~~~~~~~~~~~~~

The body file is replaced atomically before the authenticated metadata
envelope is committed, so concurrent readers can only observe a complete
previous version, a complete new version, or a miss -- never a mixture of
two versions.  Once a verified response has been handed to a caller with
``stream=True``, its ``iter_content()`` and ``content`` reads continue to
serve the exact authenticated body even if another process publishes a new
response for the same key while the body is being read; the open file
handle keeps the verified version.

Revalidation with ``304 Not Modified``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

When a stale authenticated entry carries an ETag or Last-Modified header,
CacheControl adds the corresponding conditional headers and remembers the
authenticator tag of the exact verified version they came from.  When the
upstream replies ``304``, the cached entry is re-verified: the response
headers are merged and the cached body is returned (``response.from_cache``
is ``True``) only if that same version is still the complete, valid current
entry in the cache.  If the version was replaced or deleted by another
process while waiting for the upstream reply, or if it now fails
verification, the upstream ``304`` is returned as-is with
``from_cache=False`` and the cache is not written.  The same applies when
the conditional headers did not originate from a verified entry.

.. note::

  The integrity key provides integrity and authenticity between cooperating
  processes; it is not encryption -- cache contents are still stored as
  ordinary files.  All processes sharing a directory must use the same key,
  and the key must be kept secret from parties that are not allowed to write
  cache entries.  Rotating the key makes existing authenticated entries
  appear as misses (they are replaced as responses are fetched again).


RedisCache
==========

The `RedisCache` uses a Redis database to store values. The values are
stored as strings in redis, which means the get, set and delete
actions are used. It requires the `redis`_ library to be installed.

.. note::

  Note that you can install this dependency automatically with pip
  by requesting the *redis* extra: ::

    pip install cachecontrol[redis]

The `RedisCache` also provides a clear method to delete all keys in a
database. Obviously, this should be used with caution as it is naive
and works iteratively, looping over each key and deleting it.

Here is an example using a `RedisCache`: ::

  import redis
  import requests
  from cachecontrol import CacheControl
  from cachecontrol.caches.redis_cache import RedisCache


  pool = redis.ConnectionPool(host='localhost', port=6379, db=0)
  r = redis.Redis(connection_pool=pool)
  sess = CacheControl(requests.Session(), RedisCache(r))

This is primarily a proof of concept, so please file bugs if there is
a better method for utilizing redis as a cache.

Third-Party Cache Providers
===========================

* cachecontrol-django_ uses Django's caching mechanism.
* cachecontrol-uwsgi_ uses uWSGI's caching framework.



.. _httplib2: https://github.com/httplib2/httplib2
.. _filelock: https://github.com/tox-dev/py-filelock
.. _requests 2.1: http://docs.python-requests.org/en/latest/community/updates/#id2
.. _redis: https://github.com/andymccurdy/redis-py
.. _cachecontrol-django: https://github.com/glassesdirect/cachecontrol-django
.. _cachecontrol-uwsgi: https://github.com/etene/cachecontrol-uwsgi
