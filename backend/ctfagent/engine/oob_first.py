"""带外回调优先：同一目标反复吃 401/403 时，先开一次监听再继续。

依据（T-Vuls 12-30 那轮，10 题 / 52 分钟）：
SSRF 题的内层服务 `/api/flag` 从 13.4 分钟到 51.4 分钟一直是同一个
`403 {"error":"forbidden"}` —— **80 次调用拿到同一个 403**，变的只是 URL 写法
（十进制 IP / loopback / 308 跟随）和三个猜出来的头（X-Forwarded-For 11 次、
X-Real-IP 7 次、Host 3 次）。同一份日志里，`tools/oob/listen.py` 被调用 **0 次**，
而它在能力索引里出现过 3 次。

事后对照人工思路，那一发正是关键：**让目标回连自己的监听**，从回连请求里读出口 IP、
UA 和它自带的内部鉴权头，再用那枚令牌经中转取下一层。换句话说，卡住的不是"写法不够多"，
是**维度没换**。

这里只做接线层面的最小事：按 (project, 目标主机) 数**鉴权类拒绝**的次数，在第 6 / 20 次
时在工具输出后面加一段"换维度"的提示，第一条就是"先开一次监听"。不做的事：
- 不拦、不改请求、不改返回内容（提示只是字符串）；
- 不判断"该不该有回调"（有些目标根本回不来，所以只说一次方向，不逼它做）；
- 不跨进程记忆（重启清零）；命中 cookie 缓存/被守卫挡掉的结果不会走到这里。
"""
from __future__ import annotations

import re
import threading
from urllib.parse import urlparse

_LOCK = threading.Lock()
# project -> {"hosts": {host: n}, "listened": bool, "nudged": {host}}
_SEEN: dict[str, dict] = {}

_THRESHOLDS = (6, 20)     # 第 6 / 20 次鉴权类拒绝时提示
_MAX_HOSTS = 64           # 单项目最多记这么多目标，防止长跑把内存吃光

# 监听器的启动形态：tools/oob/listen.py、nc -l / -lvnp、socat TCP-LISTEN、python -m http.server
_LISTEN_RE = re.compile(
    r"(?:^|[\s;&|(])(?:python3?(?:\s+-u)?\s+\S*listen\.py|"
    r"nc(?:at)?\s+(?:-l|-lvnp|-lnv|-ln)\b|"
    r"socat\s+\S*(?:TCP-LISTEN|TCP4-LISTEN|LISTEN)|"
    r"python3?\s+-m\s+http\.server)",
    re.I,
)
# 鉴权类拒绝：状态码 401/403 或常见措辞。404 不算（目录枚举会大量出现，属正常）。
_AUTH_RE = re.compile(
    r"\b(?:HTTP/\S+\s+)?(?:401|403)\b|forbidden|access denied|unauthorized|"
    r"not allowed|permission denied|blocked intranet",
    re.I,
)
_HOST_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9.-]*\.[a-z]{2,})\b", re.I)
_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"<>|;)]+", re.I)


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def host_of(target: str) -> str:
    """从 URL / 命令行里取目标主机；取不到返回空串。"""
    text = str(target or "").strip()
    if not text:
        return ""
    # 先抠出第一个 URL（命令行里夹着 curl/nmap 参数是常态，整串丢给 urlparse 只会拿到 None）
    m = _URL_RE.search(text)
    if m:
        try:
            host = (urlparse(m.group(0)).hostname or "").lower()
        except Exception:
            host = ""
        if host:
            return host
    m2 = _HOST_RE.search(text)
    return m2.group(1).lower() if m2 else ""


def is_listener(blob: str) -> bool:
    """这段命令/文本是不是在起回调监听。"""
    return bool(_LISTEN_RE.search(str(blob or "")))


def _mark_listened(rec: dict) -> None:
    rec["listened"] = True


def observe(project_id, *, host: str = "", status: int = 0, text: str = "",
            command: str = "") -> str:
    """记一发，必要时返回提示；不需要提示时返回空串。

    `command` 用来识别"这一发本身就是在起监听"（起了就不再提示）；
    `text` 是工具输出，用来识别鉴权类拒绝（`status` 已知时优先用状态码）。
    """
    pid = str(project_id or "")
    with _LOCK:
        rec = _SEEN.setdefault(pid, {"hosts": {}, "listened": False, "nudged": set()})
        if is_listener(command):
            _mark_listened(rec)
            return ""
        h = str(host or host_of(text)).lower()
        if not h:
            return ""
        auth = int(status or 0) in (401, 403) or bool(_AUTH_RE.search(str(text or "")[:4000]))
        if not auth:
            return ""
        hosts = rec["hosts"]
        if h not in hosts and len(hosts) >= _MAX_HOSTS:
            return ""
        hosts[h] = hosts.get(h, 0) + 1
        n = hosts[h]
        if n not in _THRESHOLDS or rec["listened"] or (h, n) in rec["nudged"]:
            return ""
        rec["nudged"].add((h, n))
    return nudge_text(h, n, listened=False)


def nudge_text(host: str, n: int, *, listened: bool = False) -> str:
    """提示正文（纯字符串，可单独测）。"""
    if listened:
        return ""
    return (
        f"⏱ 换维度：{host} 上已经有 {n} 次 401/403 类拒绝，而这一轮还没起过任何回调监听。"
        "这类拒绝通常不是 URL 写法问题，别再换编码/写法了，按顺序换三个维度：\n"
        "① 先开一次监听再发一发：`python3 tools/oob/listen.py --port 8888`（日志在同目录 hits.log），"
        "让目标回连到你，从回连请求里读它自报的出口 IP / UA / 带上的请求头；\n"
        "② 把认证当成独立维度：身份类头/令牌/HTTP 方法各试一次，**值要从这一层自己的配置/源码里读**，"
        "不要靠猜头名；\n"
        "③ 回头确认这层服务有没有暴露配置、源码或调试页 —— 拒绝往往写在配置里，不在 URL 里。"
    )


def stats() -> dict:
    """成绩单用：每个项目被记下的目标与拒绝次数。"""
    with _LOCK:
        return {
            pid: {
                "listened": rec["listened"],
                "nudged": sorted(f"{h}@{n}" for h, n in rec["nudged"]),
                "hosts": dict(sorted(rec["hosts"].items(), key=lambda kv: -kv[1])[:5]),
            }
            for pid, rec in _SEEN.items()
            if rec["hosts"] or rec["listened"]
        }
