"""造工具成本：连续几发改本地脚本/二进制、却没有一条对目标的新事实时，提醒换个更便宜的判据。

## 为什么（与具体题目无关）

有些题的题面会写"要做动态分析/搭环境"，模型于是开始**造工具**：写 C 沙箱、写几百行分析脚本、
改挂载参数……工具本身没错，但它把回合预算吃光，而**对目标的新事实一条都没多**。
2026-12 那轮：一道题 14 分钟全花在自建命名空间沙箱 + 1332 行分析脚本上，一次也没跑那个读取器，
之后这道题就再没有回合了。

## 判据（只看动作形状，不看题目内容）

- **记账/写作类**：`write_file` / `edit_file` 且路径是源码或脚本（`.py/.c/.h/.cc/.sh/.go/.rs/.pl/.rb`）；
- **破功事件**（说明"确实从目标拿到了新东西"）：`add_node`、`report_finding`、`coverage_mark`、
  `http_request`、`entry_probe`、`interactive_session`，以及命令里出现目标地址（IP/host:port）的 `run_cmd`；
- 从最近一条事实往回数，**连续 ≥ `STREAK_MIN` 发都是写作类** → 说一句。

## 口径

- 只提醒、不拦截：造工具本身不违规，违规的是"只剩工具、没有目标"；
- 同一条提醒 10 分钟内只说一次（由接线侧的去抖表管）；
- 与题目、分值、语言无关，换题照旧生效。
"""
from __future__ import annotations

import re

STREAK_MIN = 4

_AUTHOR_EXT = (".py", ".c", ".h", ".cc", ".cpp", ".sh", ".go", ".rs", ".pl", ".rb", ".js", ".ts")
_AUTHOR_TOOLS = frozenset({"write_file", "edit_file"})
_FACT_TOOLS = frozenset({
    "add_node", "report_finding", "coverage_mark", "http_request",
    "entry_probe", "interactive_session", "report_shell", "report_pivot_capability",
})
# 命令里出现"像目标地址"的东西：IPv4、host:port、或常见内网/服务名形式
_ADDR = re.compile(
    r"(?:\b\d{1,3}(?:\.\d{1,3}){3}\b)|(?:\b[a-z0-9][a-z0-9._-]*:\d{2,5}\b)",
    re.I,
)


def is_authoring(name: object, args: dict | None) -> bool:
    """这一发是不是在写本地源码/脚本。"""
    if str(name or "").strip().lower() not in _AUTHOR_TOOLS:
        return False
    path = str((args or {}).get("path") or (args or {}).get("file") or "").strip().lower()
    return path.endswith(_AUTHOR_EXT)


def is_fact(name: object, args: dict | None, text: str = "") -> bool:
    """这一发有没有可能带回"对目标的新事实"。"""
    n = str(name or "").strip().lower()
    if n in _FACT_TOOLS:
        return True
    if n == "run_cmd":
        cmd = str((args or {}).get("command") or "")
        return bool(_ADDR.search(cmd))
    return False


def streak(items: list[dict] | None, *, chunk: int = STREAK_MIN) -> int:
    """从末尾往回数：连续多少发是"造工具"（遇到事实或其它动作就停）。"""
    n = 0
    for it in reversed(list(items or [])):
        kind = str((it or {}).get("kind") or "")
        if kind != "tool_call":
            continue
        name = (it or {}).get("name")
        args = (it or {}).get("args") if isinstance((it or {}).get("args"), dict) else {}
        if is_authoring(name, args):
            n += 1
            continue
        if n:
            break
    return n


def line(n: int, *, chunk: int = STREAK_MIN) -> str:
    """说话；没到阈值就是空串。"""
    if int(n or 0) < int(chunk or STREAK_MIN):
        return ""
    return (
        f"⚠ 最近 {int(n)} 发都在写本地脚本/二进制，没有一条对目标的新事实。"
        "造工具不是进度：先确认有没有更便宜的判据（文件大小/时间戳/符号表/一次 strace/一条只读请求），"
        "有的话先拿它，再决定要不要继续写；这一段写下去之前先写清「它要回答的问题是什么」。"
    )


def evaluate(items: list[dict] | None, *, chunk: int = STREAK_MIN) -> str:
    return line(streak(items, chunk=chunk), chunk=chunk)


__all__ = ["STREAK_MIN", "is_authoring", "is_fact", "streak", "line", "evaluate"]
