"""命令级去重（P47-1）。

实测：32 号题 447 次 run_cmd 里只有 126 种（约 72% 重复）。
本模块在同项目内对**只读命令**做 60 秒缓存：重复时直接返回上次结果，
不重新执行，也不消耗目标资源。

只读判定：不含重定向/写文件/删改/启动服务等副作用；常见只读工具直接算。
"""
from __future__ import annotations

import re
import time

_WRITE_RE = re.compile(
    r"(?:>>?|2>|&>|\btee\b|\brm\b|\bmv\b|\bcp\b|\bmkdir\b|\btouch\b|"
    r"\bchmod\b|\bchown\b|\bkill\b|\bpkill\b|\bshutdown\b|\breboot\b|"
    r"\bapt(?:-get)?\s+(?:install|remove|purge|update|upgrade)|"
    r"\bpip(?:3)?\s+install|\bnpm\s+install|\bgit\s+(?:clone|pull|push)|"
    r"\bwrite_file\b|\bedit_file\b|\bpython3?\s+-c\s+.*\bopen\([^)]*['\"]w|"
    r"\bcat\s+>|\bdd\b|\bmount\b|\buseradd\b|\badduser\b)",
    re.I,
)
_READONLY_RE = re.compile(
    r"^\s*(?:ls|cat|head|tail|grep|find|pwd|whoami|id|env|printenv|"
    r"curl|wget|python3?\s+-c|python3?\s+\S+\.py|"
    r"ffuf|gobuster|dirsearch|nmap|sqlmap|nikto|whatweb|wafw00f|"
    r"read_file|edit_file|write_file)\b",
    re.I,
)


def _norm_cmd(cmd: str) -> str:
    s = " ".join(str(cmd or "").split())
    return s.strip()


def is_readonly(cmd: str) -> bool:
    s = _norm_cmd(cmd)
    if not s:
        return False
    if _WRITE_RE.search(s):
        return False
    # 明确只读或纯探测命令才缓存；含管道/多命令时保守不缓存
    if "&&" in s or ";" in s or " | " in s:
        return False
    # curl/wget 的写请求不缓存
    if re.match(r"^\s*(?:curl|wget)\b", s, re.I):
        if re.search(r"(?:\s|^)-X\s*(?:POST|PUT|PATCH|DELETE)(?:\s|$)|(?:\s|^)--data(?:\s|=)|(?:\s|^)-d(?:\s|$)", s, re.I):
            return False
    return bool(_READONLY_RE.match(s))


class CmdCache:
    """命令级去重缓存。

    P67-M6：把 TTL 从 60 秒改成"目标+参数"长期命中（默认 900 秒 = 15 分钟）。
    实测（TSecBench 42,263 次工具调用）：整体重复率 24.2%，单个 URL 被重复请求
    246 次 —— 60 秒窗口根本挡不住"换个回合再打一遍同一处"。
    长 TTL 仍可被显式绕过（命令里带 --refresh/no-cache 标记，或 x-ctfagent-no-cache 头）。
    """

    def __init__(self) -> None:
        self._items: dict[str, tuple[float, dict]] = {}

    def get(self, key: str, *, ttl: float = 60.0) -> dict | None:
        row = self._items.get(key)
        if not row:
            return None
        ts, val = row
        if time.monotonic() - ts > ttl:
            return None
        return val

    def get_stale(self, key: str) -> dict | None:
        """忽略 TTL 取最后一次结果（长 TTL 之外的兜底：只读命令永不重跑）。"""
        row = self._items.get(key)
        return row[1] if row else None

    def put(self, key: str, val: dict) -> None:
        self._items[key] = (time.monotonic(), val)
        if len(self._items) > 200:
            # 简单 LRU：删最老
            oldest = min(self._items.items(), key=lambda kv: kv[1][0])[0]
            self._items.pop(oldest, None)


def cache_for(ctx) -> CmdCache:
    c = getattr(ctx, "_cmd_cache", None)
    if c is None:
        c = CmdCache()
        setattr(ctx, "_cmd_cache", c)
    return c


def cache_key(cmd: str, cwd: str = "") -> str:
    return f"{cwd}::{_norm_cmd(cmd)}"
