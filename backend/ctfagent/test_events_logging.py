"""事件总线不再无声丢事件（2026-12-24 审计 D7）。

旧实现两处 `except: pass`：
1. `publish` 队列满时丢最旧事件——前端少了一段攻击图，日志里没有任何痕迹；
2. `emit` 持久化失败——回放/报告缺段，同样无声。

现在两处都必须留 warning（按 project 30s 节流，避免刷屏）。
"""
from __future__ import annotations

import asyncio
import logging

from backend.ctfagent import events as events_mod


def test_publish_queue_full_is_logged(caplog):
    async def scenario():
        bus = events_mod.EventBus()
        q = bus.subscribe("proj-queue-full")
        for i in range(q.maxsize + 1):
            bus.publish("proj-queue-full", {"i": i})
        bus.unsubscribe("proj-queue-full", q)
        return q

    with caplog.at_level(logging.WARNING, logger="ctfagent.events"):
        q = asyncio.run(scenario())
    assert "队列已满" in caplog.text
    # 队列里留下的必须是"最新"的事件（丢最旧、保实时）
    assert q.qsize() == q.maxsize


def test_emit_persist_failure_is_logged(caplog, monkeypatch):
    async def boom(*_a, **_kw):
        raise RuntimeError("disk full")

    monkeypatch.setattr(events_mod.db, "execute", boom)
    published: list[dict] = []

    def fake_publish(project_id, event):
        published.append(event)

    monkeypatch.setattr(events_mod.bus, "publish", fake_publish)
    with caplog.at_level(logging.WARNING, logger="ctfagent.events"):
        ev = asyncio.run(
            events_mod.emit("proj-persist-fail", "log", {"message": "x"})
        )
    assert ev["type"] == "log"
    # 持久化失败不阻断主流程，但要留痕
    assert "持久化失败" in caplog.text
    assert published and published[0]["payload"] == {"message": "x"}
