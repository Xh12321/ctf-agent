"""HTTP 响应短期缓存（正确性优先）。

只缓存 GET/HEAD。缓存键包含方法、URL、请求体以及**全部有效请求头**，
尤其是 Cookie 和 Authorization；由 ``AgentContext`` 合并后的 Cookie 也必须
参与求键，不能只在调用方显式传入时才区分。

认证或资源状态可能变化时必须失效整个上下文缓存：写请求、登录/登出端点、
以及任何 Set-Cookie 响应。``ResponseCache`` 的失效代数还能阻止失效前已经
在途的请求把旧响应重新写回。

显式请求头 ``x-ctfagent-no-cache`` 始终是强制重打逃生门，并会在发送前剥掉。
缓存异常不应影响真实请求。
"""
from __future__ import annotations

import re
import time
from urllib.parse import urlparse

_CACHEABLE_METHODS = frozenset({"GET", "HEAD"})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_AUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:login|logout|log-in|log-out|signin|signout|sign-in|sign-out)(?:/|$)",
    re.I,
)
BYPASS_HEADER = "x-ctfagent-no-cache"


def invalidates_cache(method: str) -> bool:
    """请求可能改变资源状态时返回 True（PUT/DELETE 也算，尽管语义幂等）。"""
    return str(method or "GET").upper() not in _SAFE_METHODS


def is_auth_transition(url: str) -> bool:
    """识别常见登录/登出端点；Set-Cookie 仍在响应侧另行处理。"""
    try:
        return bool(_AUTH_PATH_RE.search(urlparse(str(url or "")).path))
    except Exception:
        return False


def has_bypass_header(headers: dict | None) -> bool:
    return any(str(k).strip().lower() == BYPASS_HEADER for k in (headers or {}))


def cache_key(
    method: str,
    url: str,
    headers: dict | None,
    data: str | None,
    *,
    session: str = "default",
) -> tuple | None:
    """可缓存的请求返回键；不可缓存的返回 None。

    Cookie/Authorization 不做特殊剔除：它们是认证身份的一部分。调用方应传入
    实际发送的头（包括上下文自动注入的 Cookie），否则仍可能跨会话复用。
    """
    m = str(method or "GET").upper()
    if m not in _CACHEABLE_METHODS:
        return None
    u = str(url or "").strip()
    if not u:
        return None
    body = data if isinstance(data, str) else ""
    hdrs = headers if isinstance(headers, dict) else {}
    if has_bypass_header(hdrs):
        return None
    norm = tuple(sorted(
        (str(k).strip().lower(), str(v).strip())
        for k, v in hdrs.items()
        if str(k).strip()
    ))
    base = (m, u, norm, body)
    # 保留 default 的历史键形状；显式身份即使在同一 ResponseCache 中也不相碰。
    name = str(session or "default").strip() or "default"
    return base if name == "default" else (name, *base)


def strip_bypass_header(headers: dict | None) -> dict:
    """把 x-ctfagent-no-cache 从真正发出去的请求头里剥掉。"""
    out: dict = {}
    for k, v in (headers or {}).items():
        if str(k).strip().lower() == BYPASS_HEADER:
            continue
        out[k] = v
    return out


class ResponseCache:
    """进程内、按题隔离的短期响应缓存（不落库）。

    ``clear`` 除了清空条目还递增代数。调用方可在网络请求前记录代数，并在
    ``put(..., expected_generation=...)`` 时校验，避免在途旧响应复活旧缓存。
    """

    def __init__(self, *, ttl: float = 90.0, max_entries: int = 200) -> None:
        self.ttl = float(ttl)
        self.max_entries = int(max_entries)
        self._data: dict[tuple, tuple[float, dict]] = {}
        self._generation = 0

    @property
    def generation(self) -> int:
        return self._generation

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

    def put(
        self,
        key: tuple | None,
        value: dict | None,
        *,
        expected_generation: int | None = None,
    ) -> None:
        if key is None or not isinstance(value, dict):
            return
        if expected_generation is not None and expected_generation != self._generation:
            return
        try:
            if int(value.get("status") or 0) <= 0:  # 连接失败/异常不缓存
                return
        except Exception:
            return
        headers = value.get("headers")
        if isinstance(headers, dict):
            lowered = {str(k).lower(): str(v) for k, v in headers.items()}
            # Set-Cookie 是认证态变化信号：整个缓存都不能再视为稳定。
            if "set-cookie" in lowered:
                self.clear()
                return
            # 尊重明确的响应侧禁存语义；private 在本进程私有缓存中仍可复用。
            if "no-store" in lowered.get("cache-control", "").lower():
                return
        stored = dict(value)
        stored.pop("cached", None)
        stored.pop("cache_age", None)
        self._data[key] = (time.monotonic(), stored)
        if len(self._data) > max(1, self.max_entries):
            # 简单 FIFO 淘汰：dict 保序，弹最早插入的
            for old in list(self._data)[: len(self._data) - self.max_entries]:
                self._data.pop(old, None)

    def clear(self) -> None:
        self._data.clear()
        self._generation += 1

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
