"""HTTP 响应短期缓存：同一请求 90s 内不重复打（P35-2，2026-11-26）。

## 为什么

三大试题集实测 2967 条 `http_exchanges` 里，**完全重复（方法+URL+请求体相同）649 次 = 22%**；
裸 curl 侧更明显：`GET /src` 29 次、`GET /` 29 次、同一 payload 的 `POST /admin` 13 次、
`/robots.txt` 90 次（其中 57 次 404）。

重复打同一个请求既浪费往返（每题 thought+tool 中位 234 次），也污染攻击图。

## 纪律（保守优先，绝不能挡住真探索）

1. **只缓存 GET/HEAD**：POST/PUT/PATCH/DELETE 可能有副作用，一律不缓存；
2. **键包含 Cookie 等请求头**：登录态变了就是另一个键，不会拿旧会话的结果骗模型；
3. 响应里带 `cached` 标记与年龄，模型自己知道这是复用；
4. 想强制重打：请求头 `x-ctfagent-no-cache: 1`（该头会在发出前被剥掉）；
5. TTL 默认 90s、条目上限 200，过期即弃；
6. **任何异常都不影响真实请求**——缓存只是旁路。
"""
from __future__ import annotations

import time
from typing import Any

_CACHEABLE_METHODS = frozenset({"GET", "HEAD"})
BYPASS_HEADER = "x-ctfagent-no-cache"


def cache_key(
    method: str,
    url: str,
    headers: dict | None,
    data: str | None,
) -> tuple | None:
    """可缓存的请求返回键；不可缓存的返回 None。"""
    m = str(method or "GET").upper()
    if m not in _CACHEABLE_METHODS:
        return None
    u = str(url or "").strip()
    if not u:
        return None
    body = data if isinstance(data, str) else ""
    hdrs = headers if isinstance(headers, dict) else {}
    if any(str(k).lower() == BYPASS_HEADER for k in hdrs):
        return None
    # P67-M6b：Cookie 不参与缓存键。会话态变了但 URL 相同的话，
    # 缓存命中会返回旧内容 —— 靠 "命中即标 cached" 让模型知道这是复用，
    # 需要重打加 x-ctfagent-no-cache 头。
    norm = tuple(sorted(
        (str(k).strip().lower(), str(v).strip())
        for k, v in hdrs.items()
        if str(k).strip() and str(k).strip().lower() != "cookie"
    ))
    return (m, u, norm, body)


def strip_bypass_header(headers: dict | None) -> dict:
    """把 x-ctfagent-no-cache 从真正发出去的请求头里剥掉。"""
    out: dict = {}
    for k, v in (headers or {}).items():
        if str(k).strip().lower() == BYPASS_HEADER:
            continue
        out[k] = v
    return out


class ResponseCache:
    """进程内、按题隔离的短期响应缓存（不落库）。"""

    def __init__(self, *, ttl: float = 90.0, max_entries: int = 200) -> None:
        self.ttl = float(ttl)
        self.max_entries = int(max_entries)
        self._data: dict[tuple, tuple[float, dict]] = {}

    def get(self, key: tuple | None) -> dict | None:
        if key is None:
            return None
        row = self._data.get(key)
        if not row:
            return None
        ts, value = row
        age = time.monotonic() - ts
        if age > self.ttl:
            self._data.pop(key, None)
            return None
        out = dict(value)
        out["cached"] = True
        out["cache_age"] = round(age, 1)
        return out

    def put(self, key: tuple | None, value: dict | None) -> None:
        if key is None or not isinstance(value, dict):
            return
        if int(value.get("status") or 0) <= 0:  # 连接失败/异常不缓存
            return
        self._data[key] = (time.monotonic(), dict(value))
        if len(self._data) > max(1, self.max_entries):
            # 简单 FIFO 淘汰：dict 保序，弹最早插入的
            for old in list(self._data)[: len(self._data) - self.max_entries]:
                self._data.pop(old, None)

    def clear(self) -> None:
        self._data.clear()

    def __len__(self) -> int:
        return len(self._data)


def from_settings() -> ResponseCache:
    """按当前配置建缓存；读不到配置就用默认值。"""
    ttl, max_entries = 90.0, 200
    try:
        from .config import settings

        ttl = float(getattr(settings, "http_cache_ttl_sec", 90.0) or 0.0)
        max_entries = int(getattr(settings, "http_cache_max", 200) or 200)
    except Exception:
        pass
    return ResponseCache(ttl=ttl, max_entries=max_entries)


def duplicate_urls(
    seen: dict[str, float], records: list[dict], *, window_sec: float = 60.0,
) -> list[str]:
    """从 curl trace 记录里挑出「60s 内已打过」的 URL，并更新 seen 表。

    裸 curl 没法缓存（是子进程），但至少可以当场告诉模型：这个请求刚打过。
    """
    dup: list[str] = []
    now = time.monotonic()
    for rec in records or []:
        url = str((rec or {}).get("url") or "").strip()
        if not url:
            continue
        prev = seen.get(url)
        if prev is not None and (now - prev) <= float(window_sec):
            if url not in dup:
                dup.append(url)
        seen[url] = now
    if len(seen) > 500:
        for k in list(seen)[: len(seen) - 500]:
            seen.pop(k, None)
    return dup
