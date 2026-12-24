"""活动感知收口：DB 事件必须能推翻陈旧的进程时间戳。"""
from __future__ import annotations

import time

import pytest
import pytest_asyncio

from backend.ctfagent import db as db_mod
from backend.ctfagent.agents.session import ProjectAgent


@pytest_asyncio.fixture()
async def database(tmp_path):
    d = db_mod.Database(str(tmp_path / "activity.db")
    )
    await d.connect()
    original = db_mod.db
    db_mod.db = d
    try:
        yield d
    finally:
        db_mod.db = original
        await d.close()


def _agent():
    agent = object.__new__(ProjectAgent)
    agent.project_id = "p-activity"
    return agent


@pytest.mark.asyncio
async def test_recent_role_event_overrides_stale_session_timestamp(database):
    now = time.time()
    await database.execute(
        "INSERT INTO events(project_id,ts,type,payload) VALUES(?,?,?,?)",
        ("p-activity", now, "usage", '{"role":"web-exploit","output":10}'),
    )
    agent = _agent()
    stale = time.monotonic() - 500
    got = await agent._activity_mono("web-exploit", stale)
    assert got > stale + 100


@pytest.mark.asyncio
async def test_recent_project_event_is_conservative_fallback_and_cached(database):
    now = time.time()
    await database.execute(
        "INSERT INTO events(project_id,ts,type,payload) VALUES(?,?,?,?)",
        ("p-activity", now, "thought", '{"role":"recon","message":"working"}'),
    )
    agent = _agent()
    stale = time.monotonic() - 500
    assert await agent._activity_mono("web-exploit", stale) > stale + 100

    class Forbidden:
        async def fetchall(self, *_args, **_kwargs):
            raise AssertionError("second call within one second must use cache")

    original = db_mod.db
    db_mod.db = Forbidden()
    try:
        assert await agent._activity_mono("web-exploit", stale) > stale + 100
    finally:
        db_mod.db = original


@pytest.mark.asyncio
async def test_no_events_keeps_original_fallback(database):
    agent = _agent()
    fallback = time.monotonic() - 30
    assert await agent._activity_mono("web-exploit", fallback) == fallback
