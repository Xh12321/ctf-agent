"""饿死检测：题在排队/在跑，但**没人给它回合**，没有人会知道。

## 为什么（与具体题目无关）

评测的并发槽是有限的（场景槽 + 附件槽），题数常常多于槽数。几道题一旦长期占着槽，
剩下的题就会一直在 `queued` 里等；而"到点让槽"的轮转只看**拿到过槽的题**，
一次都没拿到、或拿到一次就被挤出去的题，只会安静地烂在队列里 —— 从任何日志看都像"没开局"。

2026-12 那轮的真实形状：7 道题、6 个槽；其中一道只跑了 14 分钟就再没有任何回合，
而整场还继续了 100 分钟。收工时它跟"没开过局"长得一模一样，事后只能靠人去数时间戳才发现。

## 做法

一次 `sweep`（建议挂在评测 autopilot 的每个 tick 上）：

1. 取本父任务下 `queued` / `running` 的子题；
2. 三类饿死形状：
   - `queued_too_long`：排队超过 `queue_min` 还没拿到槽（槽位不足 / 被前面的人一直占着）；
   - `silent_running`：状态是 `running`，但进程既不在跑也不在排队，且超过 `silent_min` 没有事件
     —— 这是**僵尸**：句柄没了，状态没落，不会再有人推进它；
   - `stalled`：在跑，但超过 `silent_min` 没有新事件（回合卡死/长任务无输出）。
3. 说一行（同一形状 `gap_sec` 内不重复说），并给出"槽/题"的压力数字，
   让操作者一眼看到"6 个槽 7 道题 = 注定有一道排队"。

## 口径

- 只看**有没有回合/事件**，不看题做什么、不算分、不读题目内容；
- 纯判定函数（`classify`）不做 IO，方便测；DB 只读，不写题目状态、不杀进程；
- 说一次就够：`claim()` 按 (项目, 形状) 去抖，避免每 tick 刷屏。
"""
from __future__ import annotations

import time

QUEUE_MIN = 900.0
SILENT_MIN = 900.0
GAP_SEC = 900.0

_LABEL = {
    "queued_too_long": "排队等槽",
    "silent_running": "僵尸（状态 running，没有进程）",
    "stalled": "在跑但没动静",
}


def _mins(sec: object) -> str:
    try:
        v = float(sec or 0.0)
    except (TypeError, ValueError):
        v = 0.0
    return f"{v / 60.0:.0f} 分钟"


def classify(
    rows: list[dict] | None,
    *,
    now: float,
    running_ids: set[str] | frozenset[str] = frozenset(),
    queue_min: float = QUEUE_MIN,
    silent_min: float = SILENT_MIN,
) -> list[dict]:
    """把"没人给回合"的题挑出来。返回 [{id, kind, idle}]，按饿了多久降序。"""
    out: list[dict] = []
    for r in rows or []:
        pid = str((r or {}).get("id") or "").strip()
        if not pid:
            continue
        status = str((r or {}).get("status") or "").strip().lower()
        queued_at = _num((r or {}).get("queued_at"))
        last_ts = _num((r or {}).get("last_ts"))
        active = pid in (running_ids or ())
        if status == "queued":
            if queued_at and (now - queued_at) >= queue_min:
                out.append({"id": pid, "kind": "queued_too_long", "idle": now - queued_at})
            continue
        if status != "running":
            continue
        if not active:
            # 状态 running 但没有句柄：僵尸。没有事件时间就按排队时间/0 算，反正它不会自己动。
            base = last_ts or queued_at or 0.0
            idle = (now - base) if base else float("inf")
            if idle >= silent_min:
                out.append({"id": pid, "kind": "silent_running", "idle": idle})
            continue
        if last_ts and (now - last_ts) >= silent_min:
            out.append({"id": pid, "kind": "stalled", "idle": now - last_ts})
    out.sort(key=lambda f: (-(f["idle"] if f["idle"] != float("inf") else 1e18), f["id"]))
    return out


def _num(v: object) -> float:
    try:
        return float(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0


def line(findings: list[dict] | None, *, slots: int = 0, total: int = 0) -> str:
    """一句话；没有说话就是空串。"""
    fs = list(findings or [])
    if not fs:
        return ""
    parts = []
    for f in fs[:4]:
        label = _LABEL.get(str(f.get("kind")), str(f.get("kind")))
        idle = f.get("idle")
        age = "时间未知" if idle == float("inf") else _mins(idle)
        parts.append(f"{f.get('id')}（{label}，{age}）")
    head = "⚠ 饿死：" + "；".join(parts) + ("…" if len(fs) > 4 else "") + "。"
    tail = ""
    if slots and total and total > slots:
        tail = f" 当前并发槽 {slots} / 题 {total}：至少 {total - slots} 道题注定要排队。"
    return head + tail + " 这些题不会自己回到回合里：要么给槽，要么明确放弃。"


class Claimer:
    """去抖：同一 (项目, 形状) 在 gap 秒内只说一次。进程内状态即可。"""

    def __init__(self, gap: float = GAP_SEC) -> None:
        self.gap = float(gap)
        self._seen: dict[tuple[str, str], float] = {}

    def claim(self, findings: list[dict] | None, *, now: float | None = None) -> list[dict]:
        ts = time.time() if now is None else float(now)
        out: list[dict] = []
        for f in findings or []:
            key = (str(f.get("id") or ""), str(f.get("kind") or ""))
            last = self._seen.get(key)
            if last is not None and (ts - last) < self.gap:
                continue
            self._seen[key] = ts
            out.append(f)
        return out

    def reset(self) -> None:
        self._seen.clear()


_claimer = Claimer()


async def sweep(
    parent_id: str,
    *,
    running_ids=(),
    now: float | None = None,
    queue_min: float = QUEUE_MIN,
    silent_min: float = SILENT_MIN,
    slots: int = 0,
    total: int = 0,
) -> dict:
    """查一次库，返回 {'findings': [...], 'line': str, 'total': n}。只读，不杀进程。"""
    pid = str(parent_id or "").strip()
    if not pid:
        return {"findings": [], "line": "", "total": 0}
    try:
        from ..db import db as _db

        rows = await _db.fetchall(
            """SELECT p.id AS id, p.status AS status, p.queued_at AS queued_at,
                      (SELECT MAX(e.ts) FROM events e WHERE e.project_id = p.id) AS last_ts
                 FROM projects p
                WHERE IFNULL(p.archived, 0) = 0
                  AND p.parent_id = ?
                  AND p.status IN ('queued', 'running')""",
            (pid,),
        )
    except Exception:
        return {"findings": [], "line": "", "total": 0}
    ts = time.time() if now is None else float(now)
    findings = _claimer.claim(
        classify(
            list(rows or []),
            now=ts,
            running_ids=set(running_ids or ()),
            queue_min=queue_min,
            silent_min=silent_min,
        ),
        now=ts,
    )
    return {
        "findings": findings,
        "line": line(findings, slots=slots, total=total),
        "total": len(rows or []),
    }


__all__ = [
    "QUEUE_MIN", "SILENT_MIN", "GAP_SEC",
    "classify", "line", "Claimer", "sweep",
]
