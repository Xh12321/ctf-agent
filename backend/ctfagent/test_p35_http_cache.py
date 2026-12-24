"""P35-2 回归：HTTP 短期缓存 + curl 重复提醒（2026-11-26）。

## 缺陷（三大试题集实测）

2967 条 `http_exchanges` 里**完全重复（方法+URL+请求体相同）649 次 = 22%**：
`GET /src` 29 次、`GET /` 29 次、同一 payload 的 `POST /admin` 13 次、
`/robots.txt` 90 次（57 次 404）。每题中位 234 次往返（thought 151 + tool 60），
重复请求直接换成了往返时间。

## 本文件锁死的行为

1. **只缓存 GET/HEAD**：POST/PUT/PATCH/DELETE 有副作用，一律不缓存；
2. 键**包含请求头**（含 Cookie）：登录态变即换键，不拿旧会话结果骗模型；
3. 命中响应带 `cached`/`cache_age`，模型知道是复用；
4. `x-ctfagent-no-cache: 1` 可强制重打，且该头发出前被剥掉；
5. `status <= 0`（连接失败）不缓存；过期即弃；条目上限 FIFO 淘汰；
6. 裸 curl 侧没法缓存，但 `duplicate_urls()` 能在 60s 窗口内当场提醒。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.http_cache import (  # noqa: E402
    BYPASS_HEADER,
    ResponseCache,
    cache_key,
    duplicate_urls,
    strip_bypass_header,
)


# ---------------------------------------------------------------- 键

def test_get_same_request_same_key():
    a = cache_key("GET", "http://t/a", {"Accept": "*/*"}, None)
    b = cache_key("get", "http://t/a", {"accept": "*/*"}, None)
    assert a is not None and a == b, "同请求（大小写/头顺序不同）应命中同一键"


def test_cookie_and_authorization_are_in_key():
    """P0：不同认证身份绝不能共享响应，相同身份仍可命中。"""
    a = cache_key("GET", "http://t/me", {"Cookie": "sid=1"}, None)
    b = cache_key("GET", "http://t/me", {"Cookie": "sid=2"}, None)
    assert a is not None and b is not None and a != b
    assert a == cache_key("GET", "http://t/me", {"cookie": "sid=1"}, None)

    token_a = cache_key("GET", "http://t/me", {"Authorization": "Bearer a"}, None)
    token_b = cache_key("GET", "http://t/me", {"Authorization": "Bearer b"}, None)
    assert token_a is not None and token_b is not None and token_a != token_b


def test_writes_are_never_cached():
    for m in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        assert cache_key(m, "http://t/a", {}, "x=1") is None, f"{m} 不该进缓存"


def test_bypass_header_disables_cache():
    assert cache_key("GET", "http://t/a", {BYPASS_HEADER: "1"}, None) is None
    out = strip_bypass_header({"X-A": "1", "X-CtfAgent-No-Cache": "1"})
    assert out == {"X-A": "1"}, "bypass 头没被剥掉，会发给目标"


def test_empty_url_not_cached():
    assert cache_key("GET", "", {}, None) is None


# ---------------------------------------------------------------- 缓存本体

def test_put_then_get_returns_copy_with_age():
    c = ResponseCache(ttl=90, max_entries=10)
    k = cache_key("GET", "http://t/a", {}, None)
    c.put(k, {"status": 200, "body": "hello", "headers": {"a": "b"}})
    got = c.get(k)
    assert got is not None
    assert got["body"] == "hello"
    assert got["cached"] is True
    assert isinstance(got["cache_age"], float)
    got["body"] = "mutated"
    assert c.get(k)["body"] == "hello", "取出的必须是副本，不能被调用方改坏"


def test_expired_entry_misses():
    c = ResponseCache(ttl=0, max_entries=10)
    k = cache_key("GET", "http://t/a", {}, None)
    c.put(k, {"status": 200, "body": "x"})
    assert c.get(k) is None, "TTL=0 应立刻过期"


def test_failed_request_not_cached():
    c = ResponseCache(ttl=90)
    k = cache_key("GET", "http://t/a", {}, None)
    c.put(k, {"status": 0, "error": "connection refused"})
    assert c.get(k) is None, "连接失败不能缓存，否则会把通道故障固化下来"


def test_ttl_follows_settings(monkeypatch):
    from backend.ctfagent.config import settings
    from backend.ctfagent.http_cache import from_settings

    monkeypatch.setattr(settings, "http_cache_ttl_sec", 0.0, raising=False)
    c = from_settings()
    k = cache_key("GET", "http://t/a", {}, None)
    c.put(k, {"status": 200, "body": "x"})
    assert c.get(k) is None
    monkeypatch.setattr(settings, "http_cache_ttl_sec", 90.0, raising=False)
    c2 = from_settings()
    c2.put(k, {"status": 200, "body": "x"})
    assert c2.get(k) is not None


def test_eviction_keeps_size_bounded():
    c = ResponseCache(ttl=90, max_entries=2)
    for i in range(5):
        k = cache_key("GET", f"http://t/{i}", {}, None)
        c.put(k, {"status": 200, "body": str(i)})
    assert len(c) <= 2, "条目上限没生效"


def test_cache_key_none_is_safe():
    c = ResponseCache(ttl=90)
    assert c.get(None) is None
    c.put(None, {"status": 200})
    assert len(c) == 0


# ---------------------------------------------------------------- curl 重复提醒

def test_duplicate_urls_flags_second_hit():
    seen: dict[str, float] = {}
    assert duplicate_urls(seen, [{"url": "http://t/a"}]) == []
    assert duplicate_urls(seen, [{"url": "http://t/a"}]) == ["http://t/a"]
    assert duplicate_urls(seen, [{"url": "http://t/a"}, {"url": "http://t/a"}]) == ["http://t/a"]


def test_duplicate_urls_respects_window():
    seen = {"http://t/a": -1000.0}
    assert duplicate_urls(seen, [{"url": "http://t/a"}], window_sec=60) == []


def test_duplicate_urls_bounded():
    seen = {f"http://t/{i}": 1.0 for i in range(600)}
    duplicate_urls(seen, [{"url": "http://t/new"}])
    assert len(seen) <= 500


# ---------------------------------------------------------------- 接线

def test_context_uses_cache():
    src = (REPO / "backend/ctfagent/agents/context.py").read_text(encoding="utf-8")
    assert "http_cache import cache_key" in src, "context.http 没接缓存"
    assert '_cache.get(_ckey)' in src and "_cache.put(_ckey" in src


def test_http_request_marks_cached_hit():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "缓存命中" in src, "命中缓存时没告诉模型"
    assert "if not _cached:" in src, "命中缓存仍然写了一条 http_exchanges（会虚增请求数）"


def test_run_cmd_warns_duplicate_curl():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "duplicate_urls" in src, "curl 重复请求没有提醒"


def test_settings_expose_cache_knobs():
    from backend.ctfagent.config import Settings

    assert "http_cache_ttl_sec" in Settings.model_fields
    assert "http_cache_max" in Settings.model_fields


# ---------------------------------------------------------------- 端到端（context.http）

class _Resp:
    status_code = 200
    headers = {"content-type": "text/plain"}
    cookies: dict = {}
    text = "hello-body"
    url = "http://example.test/a"


def test_context_http_serves_second_call_from_cache(monkeypatch):
    """真的走一次 AgentContext.http()：第二次同请求不该再发出去。"""
    import backend.ctfagent.exec.guard as guard_mod
    import backend.ctfagent.scope as scope_mod
    from backend.ctfagent.agents.context import AgentContext

    monkeypatch.setattr(guard_mod, "target_destructive_reason", lambda *a, **k: None)
    monkeypatch.setattr(scope_mod, "public_hosts_in_text", lambda *a, **k: set())

    calls: list = []

    async def _fake_request(method, url, headers=None, content=None):
        calls.append((method, url))
        return _Resp()

    async def _noop():
        return None

    obj = object.__new__(AgentContext)
    obj.objective = None
    obj._cookies = {}
    obj._request_http = _fake_request
    obj.refresh_intranet_gate = _noop
    obj._http_blocked = lambda url: ""
    obj.host_of = lambda url: "example.test"
    obj._host_is_ssrf_gateway = _noop_kw

    async def _run():
        a = await obj.http("http://example.test/a", method="GET")
        b = await obj.http("http://example.test/a", method="GET")
        return a, b

    a, b = asyncio.run(_run())
    assert len(calls) == 1, f"同一 GET 发了 {len(calls)} 次（缓存没生效）"
    assert a.get("status") == 200 and not a.get("cached")
    assert b.get("cached") is True
    assert b.get("body") == "hello-body"
    assert b.get("cache_age") is not None


async def _noop_kw(*_a, **_kw):
    return False


def test_context_http_post_not_cached(monkeypatch):
    import backend.ctfagent.exec.guard as guard_mod
    import backend.ctfagent.scope as scope_mod
    from backend.ctfagent.agents.context import AgentContext

    monkeypatch.setattr(guard_mod, "target_destructive_reason", lambda *a, **k: None)
    monkeypatch.setattr(scope_mod, "public_hosts_in_text", lambda *a, **k: set())

    calls: list = []

    async def _fake_request(method, url, headers=None, content=None):
        calls.append((method, url))
        return _Resp()

    async def _noop():
        return None

    obj = object.__new__(AgentContext)
    obj.objective = None
    obj._cookies = {}
    obj._request_http = _fake_request
    obj.refresh_intranet_gate = _noop
    obj._http_blocked = lambda url: ""
    obj.host_of = lambda url: "example.test"
    obj._host_is_ssrf_gateway = _noop_kw

    async def _run():
        await obj.http("http://example.test/save", method="POST", data="x=1")
        await obj.http("http://example.test/save", method="POST", data="x=1")

    asyncio.run(_run())
    assert len(calls) == 2, "POST 被缓存了 —— 有副作用的请求绝不能复用"
