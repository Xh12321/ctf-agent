""""连续多少发没碰目标"的读数（2026-12-24）。

依据是 T-Vuls 那轮的末段：**最后 22 分钟的 122 次调用里 104 次没碰目标**，其中 83 次读的是
自己刚写下的中间产物（`FINDINGS.md` 一类）。这不是"读税"（同一份文件反复读，见 `read_tax`），
而是**整段动作都落在自己身上**：写笔记 → 读笔记 → grep 笔记 → 再写笔记。
那一段的旗数是零，因为没有任何一发落在靶上。

这里只做一件事：数「连续多少发没碰目标」。判据用的是既有的 `ACTION_TOOL_NAMES`
（真正对目标/交互环境执行动作的工具，`agents/tools.py` 里那份，MCP 与 REST 共用），
不另起一套名单；调用方在唯一的包装层 `_with_timebox_gate` 里告诉我们"这一发是不是动作"。

限制（必须记住）：
- 进程内记忆，重启清零；切换项目互不影响。
- 只统计**调用**，不看调用结果；同一发里的并行子命令算一发。
- 只打点/只出读数，**不拦、不提示、不改输出** —— 判断权仍在使用者。
"""
from __future__ import annotations

import threading
from collections import Counter

_LOCK = threading.Lock()
# project_id -> {"streak", "best", "tools": Counter, "threshold_hit"}
_STATE: dict[str, dict] = {}

WARN_AT = 8           # 连续这么多发没碰目标就开始点名（T-Vuls 末段是 83/122，取小值先攒读数）
LINE_ON_BREAK = True  # 连发被一次真动作打断时，把刚结束的那一段打出来


def _st(pid: str) -> dict:
    st = _STATE.get(pid)
    if st is None:
        st = {"streak": 0, "best": 0, "tools": Counter(), "threshold_hit": False}
        _STATE[pid] = st
    return st


def _describe(tools: Counter, n: int) -> str:
    if not tools:
        return ""
    top = "、".join(f"{k} {v} 发" for k, v in tools.most_common(3))
    return f"（{n} 发里 {top}）"


def bump(project_id, tool: str, *, is_action: bool, threshold: int | None = None) -> str:
    """记一发调用；需要打点时返回一行文本，否则返回空串。

    - 动作发（`is_action=True`）：结束当前连发；若刚结束的那段达到阈值，返回"连发结束"读数。
    - 非动作发：连发 +1；第一次到阈值时返回一行"正在连发"读数（每段只一次）。
    """
    pid = str(project_id or "")
    name = str(tool or "")
    try:
        at = int(WARN_AT if threshold is None else threshold)
    except (TypeError, ValueError):
        at = WARN_AT
    with _LOCK:
        st = _st(pid)
        if is_action:
            n = int(st["streak"])
            tools = st["tools"]
            st["streak"] = 0
            st["tools"] = Counter()
            st["threshold_hit"] = False
            if LINE_ON_BREAK and n >= at:
                return (f"🛈 连发读数：刚才连续 {n} 发没碰目标{_describe(tools, n)}，"
                        f"这一发（{name}）回到靶面上了。")
            return ""
        st["streak"] = int(st["streak"]) + 1
        st["tools"][name] += 1
        st["best"] = max(int(st["best"]), int(st["streak"]))
        if int(st["streak"]) == at and not st["threshold_hit"]:
            st["threshold_hit"] = True
            return (f"🛈 连发读数：已经连续 {at} 发没碰目标"
                    f"{_describe(st['tools'], at)} —— 回合还在走，但靶面一点没动。")
        return ""


def stats(project_id) -> dict:
    """给复盘/尺子读：当前连发数、最长连发、总事件数。"""
    pid = str(project_id or "")
    with _LOCK:
        st = _STATE.get(pid) or {"streak": 0, "best": 0}
        return {"streak": int(st["streak"]), "best": int(st["best"]),
                "warn_at": WARN_AT}


def reset(project_id=None) -> None:
    """清空记忆（测试用；给定 project_id 只清那一个）。"""
    with _LOCK:
        if project_id is None:
            _STATE.clear()
        else:
            _STATE.pop(str(project_id or ""), None)
