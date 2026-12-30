"""观察者节流：别让"旁路监督"变成第二支主队。

## 为什么（与具体题目无关）

观察者是旁路的小模型调用（`agents/observer.py`），只在"轨迹像在打转"时请一次。
它有 `should_observe()` 的规则前置闸，但那道闸只看**这一回合的轨迹形状**，
完全不知道自己刚才已经被请过多少次。

2026-12 那轮的真实读数：`p_24b7` 一个项目里 **207 个会话中有 138 个是旁路观察者**
（同一批轨迹被反复送审），项目自己的回合反倒稀疏。观察者本身很便宜，但：
- 每个观察者都是一个真会话（占并发槽 / 占 provider 配额）；
- 同一个 verdict 反复回来（"还是 loop、还是 loop"）对模型没有任何新信息。

## 做法（三条，都是"少问一次"，不是"不问"）

1. **最小间隔**：同一项目 `MIN_GAP` 秒内不再请（默认 120s）；
2. **每小时上限**：同一项目 `MAX_PER_HOUR` 次（默认 10 次）滑动窗口；
3. **同一句话重复就升级**：`note()` 会数同一句 advice 连着给了几次；第二次
   还出现说明上一遍没被执行 —— 该换做法或收工，而不是再念第三遍。
   （注：**不是**"提前不问" —— 问之前我们并不知道模型会给什么建议，所以
   这里只提供信号，不做静默跳过。）

## 日志可复核

`allow()` 只回答"能不能"，`reason()` 连"为什么"一起给（距上次几秒 / 本小时第
几次 / 超了哪条上限），loop 把它原样写进观察者门槛那条 log —— 下一轮真跑时
读日志就能对上账，不必再猜。

## 没做的事

- 不改 `should_observe()` 的判据（那里看轨迹形状，这里只看提问频率）；
- 不按题目/项目类型区别对待（所有项目用同一套额度）；
- 不给"重要项目"开后门 —— 需要时改 `settings`，不要在代码里写例外。
"""
from __future__ import annotations

import threading
import time

MIN_GAP = 120.0        # 同一项目两次观察之间的最短间隔（秒）
MAX_PER_HOUR = 10      # 同一项目每小时最多请几次
SAME_ADVICE_GAP = 1200.0  # 同一句 advice 在这么久内不重复问（20 分钟）
WINDOW = 3600.0

# project_id -> {"calls": [ts, ...], "last": ts, "advice": (text, ts)}
_STATE: dict[str, dict] = {}
_LOCK = threading.Lock()


def reset() -> None:
    with _LOCK:
        _STATE.clear()


def _rec(pid: str) -> dict:
    return _STATE.setdefault(pid, {"calls": [], "last": 0.0, "advice": ("", 0.0)})


def reason(project_id, *, now: float | None = None,
           min_gap: float = MIN_GAP, max_per_hour: int = MAX_PER_HOUR) -> tuple[bool, str]:
    """现在能不能请？顺便把「为什么」说成一句人话（纯判定，不写状态）。

    日志里只有「按额度跳过」是没法复核的 —— 看的人不知道是刚问过还是超了
    小时上限，也不知道差多少秒。这里直接带上数字，下一轮真跑时读日志就能
    对上账，不需要再翻时间戳。
    """
    pid = str(project_id or "")
    if not pid:
        return True, "无项目归属，不节流"        # 保持既有行为
    ts = time.time() if now is None else float(now)
    with _LOCK:
        rec = _rec(pid)
        last = float(rec["last"] or 0.0)
        if last and (ts - last) < float(min_gap):
            return False, (f"距上次 {int(ts - last)} 秒 < 最小间隔 "
                           f"{int(min_gap)} 秒")
        recent = [t for t in rec["calls"] if (ts - float(t)) < WINDOW]
        cap = max(1, int(max_per_hour))
        if len(recent) >= cap:
            return False, f"本小时已请 {len(recent)} 次 ≥ 上限 {cap} 次"
        return True, f"本小时第 {len(recent) + 1} 次"


def allow(project_id, *, now: float | None = None,
          min_gap: float = MIN_GAP, max_per_hour: int = MAX_PER_HOUR) -> bool:
    """现在能不能请一次观察者？（纯判定，不写状态）"""
    ok, _ = reason(project_id, now=now, min_gap=min_gap, max_per_hour=max_per_hour)
    return ok


def note(project_id, *, verdict: str = "", advice: str = "",
         now: float | None = None) -> int:
    """记一次真实的观察（请求已发出且拿到了结论）。

    返回同一句 advice 已经**连着**给到第几次（1 = 第一次，2 = 原地重复）。
    重复不是拿来消音的：同一句话第二次还出现，说明上一遍没被执行，此时
    该升级（换做法 / 收工交旗），而不是把第三遍再念一遍。
    """
    pid = str(project_id or "")
    if not pid:
        return 0
    ts = time.time() if now is None else float(now)
    text = str(advice or "").strip()
    with _LOCK:
        rec = _rec(pid)
        rec["calls"] = [t for t in rec["calls"] if (ts - float(t)) < WINDOW] + [ts]
        rec["last"] = ts
        rep = 0
        if text:
            last_text, last_ts = rec["advice"]
            if last_text == text[:200] and (ts - float(last_ts)) < SAME_ADVICE_GAP:
                rep = int(rec.get("repeat", 0) or 0) + 1
            else:
                rep = 1
            rec["advice"] = (text[:200], ts)
            rec["repeat"] = rep
        return rep


def same_advice(project_id, advice: str, *, now: float | None = None,
                gap: float = SAME_ADVICE_GAP) -> bool:
    """这句 advice 最近是不是已经给过一次？"""
    pid = str(project_id or "")
    text = str(advice or "").strip()
    if not pid or not text:
        return False
    ts = time.time() if now is None else float(now)
    with _LOCK:
        last_text, last_ts = _rec(pid)["advice"]
    return bool(last_text) and last_text == text and (ts - float(last_ts)) < float(gap)


def stats() -> dict:
    """体检用：每个项目请了几次、最后一次多久以前。"""
    ts = time.time()
    with _LOCK:
        return {
            pid: {"calls_1h": len([t for t in rec["calls"] if (ts - float(t)) < WINDOW]),
                  "since_last": round(ts - float(rec["last"]), 1) if rec["last"] else None}
            for pid, rec in _STATE.items()
        }


__all__ = ["MIN_GAP", "MAX_PER_HOUR", "SAME_ADVICE_GAP", "allow", "reason", "note",
           "same_advice", "stats", "reset"]
