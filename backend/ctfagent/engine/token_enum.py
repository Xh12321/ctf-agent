"""令牌已通却靠猜路径判死：拿下一层路由清单，而不是试五个路径就收工。

依据（T-Vuls 12-30 那轮）：诊断转发题 **3.4 分钟就拿到 core 凭据**，3.5 分钟用
`X-Core-Token` 打通 `/healthz` 拿到 **200** —— 也就是说"这层认我了"这件事已经成立。
随后它只试了 **5 个猜出来的路径**，全 404，就把这一面收掉了；第二旗就丢在"再枚举一层"。

对照人工思路，关键转折是**把令牌当成一张地图**：令牌能过的服务通常自己就有一份
路由清单（openapi/swagger/docs/api index/robots），或源码/配置里写着下一跳的地址与凭据。
猜路径的成本高、期望收益低；**5 个猜出来的 404 不构成"这层没有东西"**。

这里只做接线层面的最小事：按 (project, 主机) 记三件事 ——
1. 这一发有没有带凭据（`Authorization` / `Bearer` / `X-*-Token` / `api_key` / `?token=` / `Cookie`）；
2. 带凭据这一发是不是回了 2xx（回了就叫"令牌已通"）；
3. 令牌通了之后，同一主机上又吃了几个 404，以及这一轮到底有没有问过服务自己的清单。

令牌已通 + 已经 3 发 404 + 没问过清单 → 在工具输出后面加一段提示（每项目一次）。
不做的事：
- 不拦、不改请求、不改返回内容；
- 不判断"这层到底有没有下一层"（有些服务就是空的，所以只说一次方向，不逼它继续）；
- 不数重复的 404 连击（那是 `_note_http404` 的「目录枚举低产」，管的是"一直在猜"；
  这里管的是"令牌已经在手上却还在猜"）；
- 不跨进程记忆（重启清零）。
"""
from __future__ import annotations

import re
import threading

_LOCK = threading.Lock()
# project -> {"authed": {host: True}, "docs": set(), "miss": {host: n}, "nudged": set()}
_SEEN: dict[str, dict] = {}

_MISS_AT = 3          # 令牌通了之后吃几个 404 就说话
_MAX_HOSTS = 64

# 这一发是不是"把凭据递出去了"。
_TOKEN_RE = re.compile(
    r"authorization\s*[:=]|\bbearer\s+[A-Za-z0-9._-]{6,}"
    r"|\bx-[a-z0-9-]*token\b|\bx-api-key\b|\bapi[_-]?key\s*[:=]|access_token|"
    r"[?&]token=|sessionid|\bJSESSIONID\b|\bCookie\b|\bcookie\s*:",
    re.I,
)
# 服务自己的路由清单/说明书。
_DOC_RE = re.compile(
    r"/openapi(?:\.json|\.yaml)?|/swagger(?:-ui|\.json|\.yaml)?|/v[23]/api-docs|"
    r"/api-docs|/redoc|/docs\b|/routes?\b|/api/?['\"]?(?:\s|$)|/graphql\b|"
    r"robots\.txt|sitemap\.xml|/actuator\b",
    re.I,
)
_NOT_FOUND_RE = re.compile(r"\b404\b|not found|no such (?:path|route|endpoint)|不存在", re.I)


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def carries_token(blob: str) -> bool:
    """这一发有没有把凭据递出去。"""
    return bool(_TOKEN_RE.search(str(blob or "")))


def is_doc_source(blob: str) -> bool:
    """这一发是不是在问服务自己的路由清单/说明书。"""
    return bool(_DOC_RE.search(str(blob or "")))


def is_not_found(status, text: str = "") -> bool:
    """这一发是不是 404（状态码优先，其次看正文措辞）。"""
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    if code:
        return code == 404
    return bool(_NOT_FOUND_RE.search(str(text or "")[:1500]))


def _ok(status) -> bool:
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        return False
    return 200 <= code < 300


def observe(project_id, *, host: str = "", status=0, text: str = "", command: str = "") -> str:
    """记一发，必要时返回提示；不需要提示时返回空串。

    `command` 是这一发本身（命令，或 `http METHOD url {...headers}`）；
    `text` 是工具输出；`status` 已知时优先用状态码。
    """
    pid = str(project_id or "")
    h = str(host or "").strip().lower()
    if not pid or not h:
        return ""
    blob = str(command or "")
    with _LOCK:
        rec = _SEEN.setdefault(
            pid, {"authed": {}, "docs": set(), "miss": {}, "nudged": set()}
        )
        if is_doc_source(blob):
            rec["docs"].add(h)
            return ""
        if carries_token(blob) and _ok(status):
            if h not in rec["authed"] and len(rec["authed"]) >= _MAX_HOSTS:
                return ""
            rec["authed"][h] = True
            return ""
        if h not in rec["authed"] or not is_not_found(status, text):
            return ""
        if h in rec["docs"] or (h, _MISS_AT) in rec["nudged"]:
            return ""
        n = int(rec["miss"].get(h, 0) or 0) + 1
        rec["miss"][h] = n
        if n < _MISS_AT:
            return ""
        rec["nudged"].add((h, _MISS_AT))
        shown = n
    return nudge_text(h, shown)


def nudge_text(host: str, n: int) -> str:
    """提示正文（纯字符串，可单独测）。"""
    return (
        f"⏱ 令牌已通，别用猜路径给它判死：{host} 上带凭据的请求已经回过 2xx，"
        f"随后 {n} 发路径全是 404，而这一轮还没问过服务自己的路由清单。\n"
        "先把清单摊开再打：`/openapi.json`、`/swagger.json`、`/v2/api-docs`、`/docs`、"
        "`/routes`、`/api`、`/graphiql`、`robots.txt`、`/actuator`；"
        "没有清单就读源码/配置（`proxy_pass`、环境变量、`docker-compose`、启动参数），"
        "里面有下一跳的地址与凭据。\n"
        "**几个猜出来的 404 不构成\"这层没有东西\"** —— 令牌能过的服务，路由通常写在它自己的说明书里。"
    )


def stats() -> dict:
    """成绩单用：哪些主机令牌通过、之后吃了几个 404、有没有问过清单。"""
    with _LOCK:
        return {
            pid: {
                "authed": sorted(rec["authed"]),
                "docs": sorted(rec["docs"]),
                "miss": dict(sorted(rec["miss"].items(), key=lambda kv: -kv[1])[:5]),
                "nudged": sorted(h for h, _n in rec["nudged"]),
            }
            for pid, rec in _SEEN.items()
            if rec["authed"] or rec["docs"] or rec["miss"]
        }
