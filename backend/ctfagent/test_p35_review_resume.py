"""P35-6b 回归：重启后的复核救援不再扫全库历史（2026-11-26）。

## 缺陷（重启实测）

`review.jobs.resume_pending_reviews()` 原本遍历**所有**非 running 项目，
把陈年 findings 的复核重新拉起来。而这些复核几乎必然失败：

    [review] p_3254474d4bfd f_ab09d2738557 secondary 已试 3 次仍未写回，先验下一条

于是一次重启就白开几十上百个 Pi 进程、烧掉对应 token，还跟正常做题抢
`pi_max_live` 槽位（实测重启后立刻有 g-01/g-02 等 12 个题的复核 Pi 在跑）。

## 本文件锁死的行为

1. 只救「最近 `review_resume_grace_sec`（默认 1800s）内收尾」的项目；
2. 每次启动最多救 `review_resume_max_projects`（默认 3）个；
3. `status=running` 的照旧跳过（活猎自己会拉复核）；
4. 没有 pending findings 的不救。
"""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.db as dbmod  # noqa: E402
import backend.ctfagent.graph.store as store_mod  # noqa: E402
import backend.ctfagent.projects as projects_mod  # noqa: E402
import backend.ctfagent.review.jobs as J  # noqa: E402
from backend.ctfagent.config import settings  # noqa: E402


class _FakeDb:
    def __init__(self, projects: list[tuple[str, str]], last_end: dict[str, float]):
        self.projects = projects
        self.last_end = last_end

    async def fetchall(self, sql, *a, **kw):
        if "FROM projects" in sql:
            return [{"id": pid, "status": st} for pid, st in self.projects]
        return []

    async def fetchone(self, sql, args=(), **kw):
        if "MAX(ended_at)" in sql:
            pid = str((args or ("",))[0])
            return {"e": self.last_end.get(pid, 0.0)}
        return None


def _wire(monkeypatch, projects, last_end, calls, *, pending=None):
    monkeypatch.setattr(dbmod, "db", _FakeDb(projects, last_end))

    async def _pending(pid):
        return [{"id": "f1", "title": "t"}] if (pending is None or pid in pending) else []

    async def _get_project(pid):
        return {"id": pid}

    async def _nosleep(*_a, **_k):
        return None

    monkeypatch.setattr(store_mod, "findings_pending_review", _pending)
    monkeypatch.setattr(projects_mod, "get_project", _get_project)
    monkeypatch.setattr(J, "schedule_drain", lambda proj: calls.append(proj["id"]))
    monkeypatch.setattr(asyncio, "sleep", _nosleep)


def test_stale_projects_are_not_resumed(monkeypatch):
    now = time.time()
    old = now - 10 * 24 * 3600          # 10 天前收尾
    projects = [(f"p_old{i}", "idle") for i in range(5)]
    calls: list = []
    _wire(monkeypatch, projects, {p: old for p, _ in projects}, calls)
    asyncio.run(J.resume_pending_reviews())
    assert calls == [], f"陈年项目被重新拉起复核：{calls}"


def test_recent_project_is_resumed(monkeypatch):
    now = time.time()
    projects = [("p_recent", "idle"), ("p_old", "idle")]
    calls: list = []
    _wire(monkeypatch, projects, {"p_recent": now - 60, "p_old": now - 10 * 86400}, calls)
    asyncio.run(J.resume_pending_reviews())
    assert calls == ["p_recent"], calls


def test_running_project_skipped(monkeypatch):
    now = time.time()
    projects = [("p_live", "running")]
    calls: list = []
    _wire(monkeypatch, projects, {"p_live": now - 10}, calls)
    asyncio.run(J.resume_pending_reviews())
    assert calls == [], "正在跑的猎不该被启动时救援重复拉起"


def test_cap_limits_projects_per_boot(monkeypatch):
    now = time.time()
    projects = [(f"p_r{i}", "idle") for i in range(10)]
    calls: list = []
    monkeypatch.setattr(settings, "review_resume_max_projects", 3, raising=False)
    _wire(monkeypatch, projects, {p: now - 30 for p, _ in projects}, calls)
    asyncio.run(J.resume_pending_reviews())
    assert len(calls) == 3, f"一次启动救了 {len(calls)} 个项目"


def test_no_pending_no_resume(monkeypatch):
    now = time.time()
    projects = [("p_r", "idle")]
    calls: list = []
    _wire(monkeypatch, projects, {"p_r": now - 30}, calls, pending=set())
    asyncio.run(J.resume_pending_reviews())
    assert calls == []


def test_settings_expose_resume_knobs():
    from backend.ctfagent.config import Settings

    fields = Settings.model_fields
    assert "review_resume_grace_sec" in fields
    assert "review_resume_max_projects" in fields


def test_source_has_grace_guard():
    src = (REPO / "backend/ctfagent/review/jobs.py").read_text(encoding="utf-8")
    assert "review_resume_grace_sec" in src
    assert "MAX(ended_at)" in src, "没有按最近收尾时间过滤"
