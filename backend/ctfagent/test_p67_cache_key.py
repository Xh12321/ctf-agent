"""P67-M6b 缓存键不含 Cookie 回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_cache_key_ignores_cookie():
    from backend.ctfagent.http_cache import cache_key

    k1 = cache_key("GET", "http://x/", {"Cookie": "a=1"}, None)
    k2 = cache_key("GET", "http://x/", {"Cookie": "b=2"}, None)
    assert k1 == k2


def test_cache_key_still_separates_methods_bodies():
    from backend.ctfagent.http_cache import cache_key

    assert cache_key("GET", "http://x/", {}, None) != cache_key("POST", "http://x/", {}, None)
    assert cache_key("GET", "http://x/", {}, "a") != cache_key("GET", "http://x/", {}, "b")


def test_bypass_header_still_works():
    from backend.ctfagent.http_cache import cache_key

    assert cache_key("GET", "http://x/", {"x-ctfagent-no-cache": "1"}, None) is None
