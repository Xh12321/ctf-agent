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

## 2026-12-30 补：只救"僵尸"，不救别的

报出来只是让人看见，题还是不会动。这里加一条**最保守**的自动恢复：

- 只救 `silent_running`（状态 running + 没有进程句柄）**且**事件已经旧 ≥ `REVIVE_MIN`；
- `queued_too_long` 不动（那是槽位不够，塞回去也是排队）；
- `stalled` 不动（有句柄 = 有人正在推进它，插一脚就是双重驱动）；
- 有 `runs.status='running'` 且 15 分钟内更新过的项目不动（引擎认为这一回合还在飞）；
- 同一项目 `REVIVE_COOLDOWN` 内只救一次；一次 sweep 最多救 `REVIVE_MAX` 个；
- 救的动作只有一件事：把项目状态改回 `queued`（让调度器重新给它槽），**不杀进程、不清账、不改配置**。

仍然不做的事：给槽/让槽（那要调度层配合），以及任何"跳过排队"的插队。
"""
from __future__ import annotations

import time

QUEUE_MIN = 900.0
SILENT_MIN = 900.0
GAP_SEC = 900.0
REVIVE_MIN = 900.0        # 僵尸要"事件也旧"到这一步才救
REVIVE_COOLDOWN = 1800.0  # 同一项目两次救之间至少隔这么久
REVIVE_MAX = 3            # 一次 sweep 最多救几个（防止一口气把队列打乱）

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

# 救过的项目 → 最近一次救的时间（进程内；重启清零，最坏情况是多救一次，代价很小）
_revived_at: dict[str, float] = {}


def reset_revivals() -> None:
    _revived_at.clear()


def pick_revivals(
    findings: list[dict] | None,
    *,
    now: float,
    revive_min: float = REVIVE_MIN,
    cooldown: float = REVIVE_COOLDOWN,
    limit: int = REVIVE_MAX,
    recent_runs: set[str] | frozenset[str] = frozenset(),
) -> list[str]:
    """从 classify 的结果里挑"可以安全救"的项目 id（纯判定，不碰库）。"""
    out: list[str] = []
    for f in findings or []:
        if str(f.get("kind") or "") != "silent_running":
            continue
        pid = str(f.get("id") or "").strip()
        if not pid or pid in (recent_runs or ()):
            continue
        idle = f.get("idle")
        try:
            idle_v = float(idle)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        if not (idle_v >= float(revive_min)) or idle_v == float("inf"):
            continue
        last = _revived_at.get(pid)
        if last is not None and (now - last) < float(cooldown):
            continue
        out.append(pid)
        if len(out) >= max(1, int(limit)):
            break
    return out


async def _recent_run_ids(rows: list[dict], *, now: float, window: float = REVIVE_MIN) -> set[str]:
    """有 `runs.status='running'` 且 window 秒内更新过的项目：别插脚。"""
    ids = [str((r or {}).get("id") or "") for r in rows or []]
    ids = [i for i in ids if i]
    if not ids:
        return set()
    try:
        from ..db import db as _db

        q = ",".join("?" for _ in ids)
        got = await _db.fetchall(
            f"""SELECT project_id AS pid, MAX(COALESCE(updated_at, started_at, 0)) AS ts
                  FROM runs WHERE status='running' AND project_id IN ({q})
                 GROUP BY project_id""",
            tuple(ids),
        )
    except Exception:
        return set()
    out = set()
    for r in got or []:
        try:
            if now - float((r or {}).get("ts") or 0) < float(window):
                out.add(str((r or {}).get("pid") or ""))
        except (TypeError, ValueError):
            continue
    return out


async def sweep(
    parent_id: str,
    *,
    running_ids=(),
    now: float | None = None,
    queue_min: float = QUEUE_MIN,
    silent_min: float = SILENT_MIN,
    slots: int = 0,
    total: int = 0,
    revive: bool = False,
) -> dict:
    """查一次库，返回 {'findings', 'line', 'total', 'revived'}。

    默认 `revive=False` 时**只读**、不杀进程；`revive=True` 时只把"僵尸"改回 `queued`。
    """
    pid = str(parent_id or "").strip()
    if not pid:
        return {"findings": [], "line": "", "total": 0, "revived": []}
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
        return {"findings": [], "line": "", "total": 0, "revived": []}
    ts = time.time() if now is None else float(now)
    all_findings = classify(
        list(rows or []),
        now=ts,
        running_ids=set(running_ids or ()),
        queue_min=queue_min,
        silent_min=silent_min,
    )
    findings = _claimer.claim(all_findings, now=ts)
    revived: list[str] = []
    if revive:
        try:
            recent = await _recent_run_ids(list(rows or []), now=ts)
            picks = pick_revivals(all_findings, now=ts, recent_runs=recent)
        except Exception:
            picks = []
        for pid in picks:
            try:
                from ..projects import update_status

                await update_status(pid, "queued")
            except Exception:
                continue
            _revived_at[pid] = ts
            revived.append(pid)
    rline = line(findings, slots=slots, total=total)
    if revived:
        rline += (f" 已把 {len(revived)} 道僵尸题改回排队（{'、'.join(revived[:3])}"
                  + ("…" if len(revived) > 3 else "") + "）；"
                  "只是重新排队，不插队、不杀进程。")
    return {
        "findings": findings,
        "line": rline,
        "total": len(rows or []),
        "revived": revived,
    }


__all__ = [
    "QUEUE_MIN", "SILENT_MIN", "GAP_SEC",
    "classify", "line", "Claimer", "sweep",
    "REVIVE_MIN", "REVIVE_COOLDOWN", "REVIVE_MAX",
    "pick_revivals", "reset_revivals",
]
