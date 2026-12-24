"""`_activity_mono` 缓存按角色合并（2026-12-24 审计 D8）。

旧实现每探一次就整表覆盖成 `{role: role_mono}`：同回合第二个 worker 探测后，
第一个角色的缓存值就没了。1 秒窗口内的后续判定因此拿不到正确条目，
要么保守续活、要么按旧时间戳误判。
"""
from __future__ import annotations

import asyncio
import time

from backend.ctfagent.agents.session import ProjectAgent


def _agent() -> ProjectAgent:
    agent = object.__new__(ProjectAgent)
    agent.project_id = "proj-cache"
    return agent


def test_probe_cache_keeps_all_roles(monkeypatch):
    now_wall = time.time()

    async def fake_fetchall(_sql, _params):
        # 两个角色都有近期事件
        return [
            {"ts": now_wall - 0.2, "payload": '{"role": "recon"}'},
            {"ts": now_wall - 0.2, "payload": '{"role": "web"}'},
        ]

    from backend.ctfagent import db as db_mod
    monkeypatch.setattr(db_mod.db, "fetchall", fake_fetchall)

    async def scenario():
        agent = _agent()
        await agent._activity_mono("recon", 0.0)
        # 1s 缓存窗口内会直接复用上次结果（不同角色必须重新查库才有自己的条目）。
        agent._activity_probe_cache["at"] = 0.0
        await agent._activity_mono("web", 0.0)
        return dict((agent._activity_probe_cache or {}).get("roles") or {})

    roles = asyncio.run(scenario())
    assert set(roles) == {"recon", "web"}
    assert all(float(v) > 0 for v in roles.values())


def test_probe_cache_degrades_after_64_roles(monkeypatch):
    async def fake_fetchall(_sql, _params):
        return []

    from backend.ctfagent import db as db_mod
    monkeypatch.setattr(db_mod.db, "fetchall", fake_fetchall)

    async def scenario():
        agent = _agent()
        agent._activity_probe_cache = {
            "at": 0.0, "project": 0.0,
            "roles": {f"role{i}": 1.0 for i in range(64)},
        }
        await agent._activity_mono("newcomer", 0.0)
        return dict((agent._activity_probe_cache or {}).get("roles") or {})

    roles = asyncio.run(scenario())
    assert roles == {"newcomer": 0.0}
