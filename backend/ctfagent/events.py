"""事件总线：自循环引擎/智能体产生的事件的唯一出口。

一处调用 emit() 即完成两件事：
1) 持久化到 events 表（供回放/报告）；
2) 发布到内存 pub/sub（供 WebSocket 实时推送到前端攻击图与对话窗口）。
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from typing import Any

from .db import db, new_id, now, _dumps

log = logging.getLogger("ctfagent.events")
_throttle: dict[str, float] = {}


def _throttled(key: str, interval: float = 30.0) -> bool:
    """同一类告警 30s 内只打一次，避免坏掉的 DB/慢消费者刷满日志。"""
    ts = time.monotonic()
    if ts - float(_throttle.get(key) or 0.0) < interval:
        return False
    _throttle[key] = ts
    return True


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, set[asyncio.Queue]] = defaultdict(set)

    def subscribe(self, project_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subs[project_id].add(q)
        return q

    def unsubscribe(self, project_id: str, q: asyncio.Queue) -> None:
        self._subs[project_id].discard(q)

    def publish(self, project_id: str, event: dict) -> None:
        for q in list(self._subs.get(project_id, ())):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                # 慢消费者：丢弃最旧一条再放入，保证实时性。
                # 丢事件必须留下痕迹，否则前端"少了一段攻击图"无从排查。
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except Exception as exc:  # noqa: BLE001
                    log.debug("事件队列替换失败 project=%s: %r", project_id, exc)
                if _throttled(f"queue-full:{project_id}"):
                    log.warning(
                        "事件队列已满，丢弃最旧事件 project=%s（订阅端消费过慢）",
                        project_id,
                    )


bus = EventBus()


async def emit(
    project_id: str,
    type: str,
    payload: dict | None = None,
    run_id: str | None = None,
    persist: bool = True,
) -> dict:
    """记录并广播一个事件。"""
    ev = {
        "id": new_id("ev_"),
        "project_id": project_id,
        "run_id": run_id,
        "ts": now(),
        "type": type,
        "payload": payload or {},
    }
    if persist:
        try:
            await db.execute(
                "INSERT INTO events(project_id, run_id, ts, type, payload) VALUES(?,?,?,?,?)",
                (project_id, run_id, ev["ts"], type, _dumps(payload or {})),
            )
        except Exception as exc:  # noqa: BLE001
            # 事件持久化失败不应阻断主流程，但必须记日志（否则回放/报告缺段无解）。
            if _throttled(f"persist:{project_id}"):
                log.warning(
                    "事件持久化失败（已跳过）project=%s type=%s: %r",
                    project_id, type, exc,
                )
    bus.publish(project_id, ev)
    return ev


async def prune_events(per_project: int = 20000, *, keep_roles: tuple = ("flag", "usage")) -> int:
    """保留每个项目最近 `per_project` 条事件（审计遗留项，2026-12-12）。

    为什么要做：events 是只增表，四局实测已经进到 1.6k 条/局；长跑会一直涨，
    `_recent_events_rows` 这类"取最近 40 条"的查询也会被拖慢。

    规则：
    - 按 (project_id) 分组，只删超出上限的**旧**行；
    - `flag` / `usage` 两类不删（旗与成本账是审计依据，删了就没法复盘）；
    - 一次删完，返回删除行数；失败静默（清理失败不该影响做题）。
    """
    if per_project is None or int(per_project) <= 0:
        return 0
    limit = int(per_project)
    total = 0
    try:
        projects = await db.fetchall("SELECT DISTINCT project_id FROM events WHERE project_id IS NOT NULL")
    except Exception as exc:  # noqa: BLE001
        log.debug("prune_events 取项目列表失败: %r", exc)
        return 0
    for row in projects or []:
        pid = str(row.get("project_id") or "")
        if not pid:
            continue
        try:
            n = await db.fetchone(
                "SELECT COUNT(*) AS c FROM events WHERE project_id=?", (pid,)
            )
            count = int((n or {}).get("c") or 0)
            if count <= limit:
                continue
            cutoff = await db.fetchone(
                "SELECT id FROM events WHERE project_id=? ORDER BY id DESC LIMIT 1 OFFSET ?",
                (pid, limit),
            )
            if not cutoff:
                continue
            ph = ",".join("?" for _ in keep_roles) or "''"
            sql = (
                f"DELETE FROM events WHERE project_id=? AND id < ? AND type NOT IN ({ph})"
            )
            params = [pid, cutoff["id"], *keep_roles]
            before = count
            await db.execute(sql, tuple(params))
            n2 = await db.fetchone("SELECT COUNT(*) AS c FROM events WHERE project_id=?", (pid,))
            total += max(0, before - int((n2 or {}).get("c") or 0))
        except Exception as exc:  # noqa: BLE001
            log.debug("prune_events 清理失败 pid=%s: %r", pid, exc)
            continue
    return total
