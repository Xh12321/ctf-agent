"""命令归一化（P49 体检项 3/4）。

## 为什么要这个模块

体检（2026-11-29）在最近一轮 40 题上实测：

- run_cmd **1,537 次里有 1,329 次（86%）以 `cd <绝对工作区> &&` 开头**，
  前缀合计 91,824 字符/轮；而 `run_shell` 本来就把 cwd 设成工作区
  （`agents/context.py: run_shell(..., cwd=self.workspace_dir)`）——纯冗余。
- 更糟的是 `cmdcache.is_readonly()` 见到 `&&` 就保守不缓存 →
  这 86% 的命令连 60 秒命令去重都吃不到。
- 裸 curl 占 HTTP 流量的 93.5%，但 `http_cache` 只接在 `http_request` 上。

所以这里做两件**只读、可逆**的归一化：

1. `strip_workspace_cd()`：只剥掉**目标恰好是工作区**的 `cd … &&` 前缀；
   指到子目录/别处的 `cd` 原样保留。
2. `simple_curl_get()`：识别「单 URL、纯 GET、无写副作用、无输出重定向」的
   裸 curl，交给调用方走同一份 90s 响应缓存；任何拿不准的形态一律返回空
   （宁可不缓存，也不能改变 curl 语义）。
"""
from __future__ import annotations

import os
import re
import shlex

_CD_RE = re.compile(r"^\s*cd\s+(\"[^\"]*\"|'[^']*'|\S+)\s*&&\s*", re.S)

# curl 命令里出现这些字符就不是「纯粹的一次 GET」：管道/重定向/多命令都会改变输出。
_SHELL_META_RE = re.compile(r"[|;&<>`\n\r]|\$\(")

# 允许的开关：只影响传输/错误展示，不改变「取 URL 的 body」这一语义。
_SAFE_FLAGS = frozenset({
    "-s", "-S", "-k", "-L", "-f", "-g", "-4", "-6",
    "-sS", "-Ss", "-sL", "-sk", "-sK", "-sSL", "-sSk", "-skL", "-sSkL",
    "--silent", "--show-error", "--insecure", "--location", "--fail", "--globoff",
    "--compressed", "--path-as-is", "--http1.1", "--http2", "--http2-prior-knowledge",
})
# 带一个取值的开关：值不影响缓存键（URL 才是键），允许它们存在。
_VALUE_FLAGS = frozenset({"-m", "--max-time", "--connect-timeout", "--retry"})


def _unquote(tok: str) -> str:
    t = tok.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
        return t[1:-1]
    return t


def strip_workspace_cd(command: str, workspace: str) -> str:
    """剥掉「cd <工作区> &&」前缀；其它 cd 一律不动。

    >>> strip_workspace_cd("cd /ws && ls -la", "/ws")
    'ls -la'
    >>> strip_workspace_cd("cd /ws/loot && ls", "/ws")
    'cd /ws/loot && ls'
    """
    if not command or not workspace:
        return command
    m = _CD_RE.match(command)
    if not m:
        return command
    target = _unquote(m.group(1))
    if not target or target == "-":
        return command
    ws = str(workspace)
    same = os.path.normpath(target) == os.path.normpath(ws)
    if not same:
        try:
            same = os.path.realpath(target) == os.path.realpath(ws)
        except OSError:
            same = False
    if not same:
        return command
    rest = command[m.end():].strip()
    return rest or command


def simple_curl_get(command: str) -> str:
    """纯 GET 的裸 curl → 返回 URL；拿不准就返回空串（不拦截）。"""
    raw = str(command or "").strip()
    if not raw or _SHELL_META_RE.search(raw):
        return ""
    try:
        parts = shlex.split(raw)
    except ValueError:
        return ""
    if not parts or os.path.basename(parts[0]) != "curl":
        return ""
    urls: list[str] = []
    i = 1
    while i < len(parts):
        tok = parts[i]
        if tok in _VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            if tok not in _SAFE_FLAGS:
                return ""
            i += 1
            continue
        urls.append(tok)
        i += 1
    if len(urls) != 1:
        return ""
    url = urls[0]
    if not re.match(r"^https?://[^\s]+$", url):
        return ""
    return url
