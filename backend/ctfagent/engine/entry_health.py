"""入口应用层健康：区分「TCP 通但上游挂了」和「真的活着」。

## 为什么需要（2026-11-09 bctf-2026 复盘，ATLAS/HELM 实证）

原有判活只做 TCP 三次握手（`_tcp_alive` / `_entry_reachable`）。但当目标是
`nginx → 上游应用` 的两层结构时，**nginx 进程活着、TCP 永远可连**，而反代
上游没起来，所有业务路径都回 `502 Bad Gateway`。

实测代价：ATLAS 40 分钟里 373 次 502、HELM 179 次、Federation 131 次，
三题合计 121 min（占靶场总时长 17%）全部因为 `_entry_reachable` 返回 True
而**从未触发过一次 rebind**。rebind 代码（`_revive_ephemeral_entry`）和平台
API 其实早就有了，缺的只是「应用层不可用」这个触发信号。

## 判定原则（宁可漏判，不可误判）

误判代价极大：把「正常运转的登录页 401」或「WAF 拦截页 403」当成挂掉，
会导致对一个好容器反复 rebind，把时间浪费在重建上，甚至丢掉已建立的会话。

因此只有**明确表示代理/上游失效**的信号才算 down：

| 信号 | 判定 | 理由 |
|---|---|---|
| `502` `503` `504` | down | 网关明确报上游不可用 |
| 响应体含 `upstream connect error` / `no live upstreams` / `connect() failed` | down | envoy/nginx 的典型上游故障文案 |
| 连接被拒绝 / 超时 / DNS 失败 | down | 传输层就不通 |
| `200` / `301` / `302` / `401` / `403` / `404` / `405` / `500` | **up** | 应用层在应答，说明后端活着 |
| `429` | **up** | 限流是应用行为，不是挂掉 |
| 空响应但 TCP 通 | up（保守） | 可能是非 HTTP 协议，交给上层判断 |

注意 `500` 不算 down：那是应用自己抛错，属于「活着但有 bug」，正是该继续打的信号。
"""
from __future__ import annotations

from dataclasses import dataclass, field

# 明确表示「网关在、但上游不可用」的状态码
_UPSTREAM_DOWN_STATUS = frozenset({502, 503, 504})

# 网关/代理的上游故障特征串（小写匹配响应体）
_UPSTREAM_DOWN_MARKERS: tuple[str, ...] = (
    "upstream connect error",
    "upstream prematurely closed",
    "no live upstreams",
    "no healthy upstream",
    "connect() failed",
    "connection refused",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "failed to connect to upstream",
    "upstream server temporarily disabled",
)

# 这些状态码说明应用层确实在应答（哪怕拒绝我们）
_ALIVE_STATUS = frozenset({200, 201, 202, 204, 206, 301, 302, 303, 304,
                          307, 308, 400, 401, 403, 404, 405, 406, 409,
                          410, 411, 413, 415, 418, 422, 429, 500, 501, 505})


@dataclass
class EntryHealth:
    """入口健康判定结果。"""

    alive: bool = False
    """应用层是否可用（True=能打，False=该 rebind）。"""

    status: int = 0
    """HTTP 状态码；0 表示没拿到响应。"""

    reason: str = ""
    """判定依据（可读，进日志/台账）。"""

    layer: str = "none"
    """`app` / `gateway` / `transport` / `none`，说明结论来自哪一层。"""

    samples: list[int] = field(default_factory=list)
    """多路径探测到的状态码，便于人工复核。"""


def classify_response(status: int, body: str = "") -> EntryHealth:
    """按状态码 + 响应体判活。纯函数，便于单测。"""
    st = int(status or 0)
    low = (body or "").lower()

    # 1) 网关明确报上游不可用
    if st in _UPSTREAM_DOWN_STATUS:
        return EntryHealth(alive=False, status=st, layer="gateway",
                           reason=f"HTTP {st}：网关报上游不可用")
    # 2) 状态码不明确时,才看故障文案(避免 200 页面里引用 "bad gateway" 被误判)
    if st == 0 or st >= 500:
        for marker in _UPSTREAM_DOWN_MARKERS:
            if marker in low:
                return EntryHealth(alive=False, status=st, layer="gateway",
                                   reason=f"响应体命中上游故障特征：{marker}")
    # 3) 应用层在应答
    if st in _ALIVE_STATUS or (200 <= st < 600):
        return EntryHealth(alive=True, status=st, layer="app",
                           reason=f"HTTP {st}：应用层在应答")
    return EntryHealth(alive=True, status=st, layer="none",
                       reason=f"HTTP {st}：无法判定，按可用处理")


def transport_failure(exc: BaseException | str) -> EntryHealth:
    """传输层失败 → 明确 down。"""
    msg = str(exc)[:160]
    return EntryHealth(alive=False, status=0, layer="transport",
                       reason=f"传输层失败：{msg}")


def should_rebind(health: EntryHealth, *, prior_failures: int = 0, threshold: int = 2) -> bool:
    """是否值得 rebind。

    要求**连续**失败达到阈值才触发 —— 单次 502 可能是上游重启的瞬时抖动
    （实测 HELM 就是间歇性 503），立刻重建反而打断正在恢复的容器。
    """
    return (not health.alive) and prior_failures + 1 >= max(1, threshold)


async def probe_entry_health(
    host: str,
    port: int = 80,
    *,
    timeout: float = 5.0,
    objective: str | None = None,
    paths: tuple[str, ...] = ("/",),
) -> EntryHealth:
    """对授权入口做应用层健康探测。

    只打根路径（可选少量业务路径），不枚举、不爆破：这是判活，不是侦察。
    红队/SRC 必须走代理（与 `probe_entry_http` 同一纪律），拿不到代理就返回
    「无法判定但 alive=True」，绝不因为代理不可用而误判目标挂了。
    """
    if not host:
        return EntryHealth(alive=False, reason="无主机名", layer="transport")

    try:
        port_i = int(port or 80)
    except (TypeError, ValueError):
        port_i = 80
    scheme = "https" if port_i == 443 else "http"

    proxy = None
    must = False
    try:
        from ..proxy.pool import pool
        must = pool.must_proxy(objective)
        if must:
            proxy = await pool.wait_pick(8.0)
            if not proxy:
                # 代理拿不到 ≠ 目标挂了。保守判活，交给上层别的信号。
                return EntryHealth(alive=True, status=0, layer="none",
                                   reason="代理不可用，无法判定（按可用处理）")
    except Exception:
        if must:
            return EntryHealth(alive=True, status=0, layer="none",
                               reason="代理异常，无法判定（按可用处理）")

    samples: list[int] = []
    last: EntryHealth | None = None
    try:
        import httpx
    except Exception as exc:  # pragma: no cover - httpx 是硬依赖
        return transport_failure(exc)

    kw: dict = {"timeout": timeout, "follow_redirects": True, "verify": False}
    if proxy:
        kw["proxy"] = proxy

    try:
        async with httpx.AsyncClient(**kw) as cli:
            for path in (paths or ("/",)):
                url = f"{scheme}://{host}:{port_i}{path}"
                try:
                    r = await cli.get(url, headers={
                        "User-Agent": "ctf-agent-Flash-health/1",
                        "Accept": "text/html,application/json,*/*",
                    })
                except Exception as exc:
                    last = transport_failure(exc)
                    samples.append(0)
                    continue
                body = ""
                try:
                    body = (r.content or b"")[:2000].decode("utf-8", "replace")
                except Exception:
                    body = ""
                h = classify_response(int(r.status_code or 0), body)
                samples.append(int(r.status_code or 0))
                # 任一探测点判定 alive 就认为入口可用（多路径是为了减少误判）
                if h.alive:
                    h.samples = samples
                    return h
                last = h
    except Exception as exc:
        return transport_failure(exc)

    out = last or EntryHealth(alive=True, reason="无响应但未报错（按可用处理）",
                              layer="none")
    out.samples = samples
    return out
