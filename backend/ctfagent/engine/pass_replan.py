"""遍末重排的**量尺**：先只看、不排（2026-12-24）。

T-Vuls 那轮最贵的结构性浪费不是打不动，是「**遍间只回两道题**」：8 道 0 旗的题只跑了一遍，
第二遍（7.6 分钟）只回了 SSRF 预览与 IPTV，其余题的注意力就这么没了。修它要动选题顺序
（`benchmark.schedule_fill_ids` 的桶结构），但顺序一动就没有干净基线可比 —— 所以这一步只做
**只读打点**：每轮开局把候选池摊成一行

    🛈 本遍候选：N 道（0 旗 M 道、本遍预算用 <30% K 道、从没跑过 J 道）

攒够几轮读数，再决定要不要真改排序。判据全是纯函数、与题目无关：

- **0 旗**：`flags == 0`；
- **本遍预算用 <30%**：`elapsed_sec` 已知、`budget_sec > 0`，且 `elapsed_sec < 0.3 * budget_sec`。
  `elapsed_sec` 未知（没有 hunt 时钟的老题）**不计入** —— "不知道"不等于"用得少"；
- **从没跑过**：`attempts == 0`。

同一行连着出现就不重复打（`note()`），否则每轮都刷一条会把日志淹没。

不做事：
- 不改顺序、不改并发、不改让槽（那是下一件事，要有基线才敢动）；
- 不按题目知识打标（判据只看旗数/耗时/次数）；
- 不进 DB 新表（只打一行 log）。
"""
from __future__ import annotations

import threading

LOW_RATIO = 0.3

_LOCK = threading.Lock()
_SEEN: dict[str, str] = {}


def reset() -> None:
    """清空去重记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def _num(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def classify(rows, *, budget_sec=0) -> dict:
    """把候选池摊成三类计数 + 三份 id 清单（纯函数）。"""
    out = {"total": 0, "zero": [], "low_budget": [], "never_run": []}
    budget = _num(budget_sec) or 0.0
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        out["total"] += 1
        pid = str(row.get("id") or "")
        try:
            flags = int(row.get("flags") or 0)
        except (TypeError, ValueError):
            flags = 0
        try:
            attempts = int(row.get("attempts") or 0)
        except (TypeError, ValueError):
            attempts = 0
        used = _num(row.get("elapsed_sec"))
        if flags <= 0:
            out["zero"].append(pid)
        if attempts <= 0:
            out["never_run"].append(pid)
        if used is not None and budget > 0 and used < LOW_RATIO * budget:
            out["low_budget"].append(pid)
    return out


def candidates_line(rows, *, budget_sec=0) -> str:
    """那一行日志（纯字符串）。候选池空时返回空串，不刷空行。"""
    info = classify(rows, budget_sec=budget_sec)
    n = int(info["total"])
    if n <= 0:
        return ""
    return (f"🛈 本遍候选：{n} 道（0 旗 {len(info['zero'])} 道、"
            f"本遍预算用 <30% {len(info['low_budget'])} 道、"
            f"从没跑过 {len(info['never_run'])} 道）")


def note(project_id, line: str) -> bool:
    """这行值不值得打：和上一条一样就返回 False（去重按项目）。"""
    pid = str(project_id or "")
    text = str(line or "")
    if not pid or not text:
        return False
    with _LOCK:
        if _SEEN.get(pid) == text:
            return False
        _SEEN[pid] = text
    return True
