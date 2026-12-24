"""P0 回归：HTTP 缓存键必须隔离 Cookie/Authorization。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_cache_key_separates_cookie():
    from backend.ctfagent.http_cache import cache_key

    k1 = cache_key("GET", "http://x/", {"Cookie": "a=1"}, None)
    k2 = cache_key("GET", "http://x/", {"Cookie": "b=2"}, None)
    assert k1 is not None and k2 is not None and k1 != k2
    assert k1 == cache_key("GET", "http://x/", {"cookie": "a=1"}, None)


def test_cache_key_separates_authorization():
    from backend.ctfagent.http_cache import cache_key

    k1 = cache_key("GET", "http://x/", {"Authorization": "Bearer a"}, None)
    k2 = cache_key("GET", "http://x/", {"Authorization": "Bearer b"}, None)
    assert k1 is not None and k2 is not None and k1 != k2


def test_cache_key_still_separates_methods_bodies():
    from backend.ctfagent.http_cache import cache_key

    assert cache_key("GET", "http://x/", {}, None) != cache_key("POST", "http://x/", {}, None)
    assert cache_key("GET", "http://x/", {}, "a") != cache_key("GET", "http://x/", {}, "b")


def test_bypass_header_still_works():
    from backend.ctfagent.http_cache import cache_key

    assert cache_key("GET", "http://x/", {"x-ctfagent-no-cache": "1"}, None) is None
