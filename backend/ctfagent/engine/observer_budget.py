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
3. **同判断去重**：若上一次的 verdict 和 advice 与这次要问的处境相同（同一句 advice
   已经在最近 `SAME_ADVICE_GAP` 秒内给过），就不再请 —— 因为模型看到的轨迹几乎一样，
   大概率给同一句话。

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


def allow(project_id, *, now: float | None = None,
          min_gap: float = MIN_GAP, max_per_hour: int = MAX_PER_HOUR) -> bool:
    """现在能不能请一次观察者？（纯判定，不写状态）"""
    pid = str(project_id or "")
    if not pid:
        return True          # 没有项目归属的调用不节流（保持既有行为）
    ts = time.time() if now is None else float(now)
    with _LOCK:
        rec = _rec(pid)
        if rec["last"] and (ts - float(rec["last"])) < float(min_gap):
            return False
        recent = [t for t in rec["calls"] if (ts - float(t)) < WINDOW]
        return len(recent) < max(1, int(max_per_hour))


def note(project_id, *, verdict: str = "", advice: str = "",
         now: float | None = None) -> None:
    """记一次真实的观察（请求已发出且拿到了结论）。"""
    pid = str(project_id or "")
    if not pid:
        return
    ts = time.time() if now is None else float(now)
    with _LOCK:
        rec = _rec(pid)
        rec["calls"] = [t for t in rec["calls"] if (ts - float(t)) < WINDOW] + [ts]
        rec["last"] = ts
        if str(advice or "").strip():
            rec["advice"] = (str(advice).strip()[:200], ts)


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


__all__ = ["MIN_GAP", "MAX_PER_HOUR", "SAME_ADVICE_GAP", "allow", "note",
           "same_advice", "stats", "reset"]
