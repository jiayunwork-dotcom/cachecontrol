..
  SPDX-FileCopyrightText: SPDX-FileCopyrightText: 2015 Eric Larson

  SPDX-License-Identifier: Apache-2.0

====================
 Using CacheControl
====================

CacheControl assumes you are using a `requests.Session` for your
requests. If you are making ad-hoc requests using `requests.get` then
you probably are not terribly concerned about caching.

There are two way to use CacheControl, via the wrapper and the
adapter.


Wrapper
=======

The easiest way to use CacheControl is to utilize the basic
wrapper. Here is an example: ::

  import requests
  import cachecontrol

  sess = cachecontrol.CacheControl(requests.Session())
  resp = sess.get('http://google.com')

This uses the default cache store, a thread safe in-memory dictionary.


Adapter
=======

The other way to use CacheControl is via a requests `Transport
Adapter`_.

Here is how the adapter works: ::

  import requests
  import cachecontrol

  sess = requests.Session()
  sess.mount('http://', cachecontrol.CacheControlAdapter())

  resp = sess.get('http://google.com')


Under the hood, the wrapper method of using CacheControl mentioned
above is the same as this example.


Cache-Only Requests (only-if-cached)
====================================

Sending a request with a standalone ``Cache-Control: only-if-cached``
directive (no value; the directive name is matched case-insensitively)
makes CacheControl answer it from the cache only.  A cache hit is
returned as usual with ``from_cache == True``.  A cache miss produces
a synthesized ``504 Gateway Timeout`` response with an empty body and
``from_cache == False`` instead of contacting the origin server.  The
cache-only check never modifies the cache, never adds conditional
request headers and never initiates a transport.

With the wrapper: ::

  import requests
  import cachecontrol

  sess = cachecontrol.CacheControl(requests.Session())
  resp = sess.get('http://example.com',
                  headers={'Cache-Control': 'only-if-cached'})
  if resp.status_code == 504:
      print('not in the cache')

The same works with a directly mounted adapter: ::

  import requests
  import cachecontrol

  sess = requests.Session()
  sess.mount('http://', cachecontrol.CacheControlAdapter())
  resp = sess.get('http://example.com',
                  headers={'Cache-Control': 'only-if-cached'})

When the session is wrapped with ``CacheControl(...)``, the cache-only
requirement follows the whole redirect chain: once the first hop
carries the directive, every later hop is answered from the cache as
well, even across hosts.  If a redirect leads to an adapter that is
not a ``CacheControlAdapter``, that hop answers 504 without calling
the adapter.  With ``allow_redirects=False`` the prepared
``response.next`` request keeps the directive, so the chain can be
continued manually with ``session.send(response.next)``.


Use a Different Cache Store
===========================

Both the wrapper and adapter classes allow providing a custom cache
store object for storing your cached data. Here is an example using
the provided `FileCache` from CacheControl: ::

  import requests

  from cachecontrol import CacheControl

  # NOTE: This requires filelock be installed
  from cachecontrol.caches import FileCache

  sess = CacheControl(requests.Session(),
                      cache=FileCache('.webcache'))


The `FileCache` will create a directory called `.webcache` and store a
file for each cached request.



.. _Transport Adapter: http://docs.python-requests.org/en/latest/user/advanced/#transport-adapters
