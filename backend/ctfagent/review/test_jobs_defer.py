"""活猎后置评级/撰稿、停猎 drain 去重与失败上限的真实状态机回归。"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from backend.ctfagent.config import settings
from backend.ctfagent.graph import store as gstore
from backend.ctfagent.report import pi_finding_page as pages
from backend.ctfagent.review import jobs as J


@pytest.fixture(autouse=True)
def clean_job_state():
    J._JOBS.clear()
    J._ACTIVE.clear()
    J._AUTO_ATTEMPTS.clear()
    J._DRAINING.clear()
    yield
    J._JOBS.clear()
    J._ACTIVE.clear()
    J._AUTO_ATTEMPTS.clear()
    J._DRAINING.clear()


def _live_agent(correct: int = 0, needed: int = 2):
    project = {"id": "p", "config": {"objective": "flag", "flag_count": needed}}
    ctx = SimpleNamespace(
        project=project,
        flags_correct=correct,
        flags_needed=needed,
        goal_reached=False,
    )
    return SimpleNamespace(
        project_id="p", project=project, ctx=ctx,
        objective="flag", _stopped=False,
    )


def _patch_no_live(monkeypatch):
    monkeypatch.setattr(J, "live_hunt_agent", lambda _pid: None)


def _patch_pages(monkeypatch, calls: list[str]):
    async def fill(pid, *, project=None):
        calls.append(pid)
        return 0

    monkeypatch.setattr(pages, "fill_missing_pi_pages", fill)


def test_active_hunt_defers_rating_but_allows_light_secondary(monkeypatch):
    agent = _live_agent(correct=1, needed=2)
    monkeypatch.setattr(J, "live_hunt_agent", lambda _pid: agent)

    assert J.try_claim("p", "f", "rating", source="auto") is None
    with pytest.raises(J.ReviewBusy):
        J.claim("p", "f", "rating", source="manual")
    assert ("p", "f", "rating") not in J._AUTO_ATTEMPTS, "后置不能消耗失败次数"
    secondary = J.try_claim("p", "f", "secondary", source="auto")
    assert secondary is not None
    assert secondary["status"] == "queued"
    assert J.try_claim("p", "f", "secondary", source="auto") is None, "running 重复 claim"


def test_full_score_reopens_rating(monkeypatch):
    agent = _live_agent(correct=2, needed=2)
    monkeypatch.setattr(J, "live_hunt_agent", lambda _pid: agent)

    rating = J.try_claim("p", "f", "rating", source="auto")
    assert rating is not None
    assert rating["mode"] == "rating"


def test_running_and_done_are_both_deduplicated(monkeypatch):
    _patch_no_live(monkeypatch)
    first = J.claim("p", "f", "secondary", source="auto")
    with pytest.raises(J.ReviewBusy):
        J.claim("p", "f", "secondary", source="manual")
    J.release(first["id"], status="done")

    assert J.try_claim("p", "f", "secondary", source="auto") is None
    with pytest.raises(J.ReviewBusy):
        J.claim("p", "f", "secondary", source="manual")
    assert len(J._JOBS) == 1


def test_full_report_gate_does_not_compose_while_hunting(monkeypatch):
    agent = _live_agent(correct=0, needed=1)
    monkeypatch.setattr(J, "live_hunt_agent", lambda _pid: agent)
    compose = AsyncMock(return_value={})
    fetchone = AsyncMock(return_value=None)
    monkeypatch.setattr(pages, "compose_pi_page", compose)
    monkeypatch.setattr(pages.db, "fetchone", fetchone)
    finding = {"id": "f", "project_id": "p", "secondary_verified": 1}

    got = asyncio.run(pages.ensure_pi_page("p", finding, project=agent.project))

    assert got == finding
    compose.assert_not_awaited()
    fetchone.assert_not_awaited()


def test_full_report_gate_reopens_after_full_score(monkeypatch):
    agent = _live_agent(correct=1, needed=1)
    monkeypatch.setattr(J, "live_hunt_agent", lambda _pid: agent)
    finding = {
        "id": "f", "project_id": "p", "secondary_verified": 1,
        "verification_status": "verified",
    }
    spec = {key: f"final {key}" for key in pages.PAGE_KEYS}
    compose = AsyncMock(return_value=spec)
    save = AsyncMock()
    monkeypatch.setattr(pages.db, "fetchone", AsyncMock(return_value=dict(finding)))
    monkeypatch.setattr(pages, "compose_pi_page", compose)
    monkeypatch.setattr(pages, "save_pi_page", save)

    got = asyncio.run(pages.ensure_pi_page("p", finding, project=agent.project))

    compose.assert_awaited_once()
    save.assert_awaited_once()
    assert got["report_summary"] == "final report_summary"


def test_idle_drains_secondary_rating_then_pages_once(monkeypatch):
    _patch_no_live(monkeypatch)
    monkeypatch.setattr(settings, "review_idle_sessions", True, raising=False)
    needed = {"secondary", "rating"}
    runs: list[str] = []
    page_calls: list[str] = []
    _patch_pages(monkeypatch, page_calls)

    async def pending(_pid):
        if not needed:
            return []
        mode = "both" if len(needed) == 2 else next(iter(needed))
        return [{"id": "f", "project_id": "p", "title": "t", "_review_mode": mode}]

    async def run_idle(_project, finding, mode, _job_id):
        assert finding["_job_id"]
        runs.append(mode)
        needed.remove(mode)

    monkeypatch.setattr(gstore, "findings_pending_review", pending)
    monkeypatch.setattr(J, "_run_idle", run_idle)

    asyncio.run(J._drain({"id": "p"}))

    assert runs == ["secondary", "rating"]
    assert page_calls == ["p"]
    assert "p" not in J._DRAINING


def test_failure_is_capped_and_does_not_block_next_finding(monkeypatch):
    _patch_no_live(monkeypatch)
    monkeypatch.setattr(settings, "review_idle_sessions", True, raising=False)
    _patch_pages(monkeypatch, [])
    rows = [
        {"id": "bad", "project_id": "p", "_review_mode": "secondary"},
        {"id": "good", "project_id": "p", "_review_mode": "secondary"},
    ]

    async def pending(_pid):
        return [dict(row) for row in rows]

    attempts: dict[str, int] = {}

    async def run_idle(_project, finding, _mode, _job_id):
        fid = finding["id"]
        attempts[fid] = attempts.get(fid, 0) + 1
        if fid == "bad":
            raise RuntimeError("synthetic review failure")

    monkeypatch.setattr(gstore, "findings_pending_review", pending)
    monkeypatch.setattr(J, "_run_idle", run_idle)

    asyncio.run(J._drain({"id": "p"}))

    assert attempts == {"bad": J.REVIEW_ATTEMPT_CAP, "good": 1}
    assert sum(job["status"] == "error" for job in J._JOBS.values()) == J.REVIEW_ATTEMPT_CAP
    assert sum(job["status"] == "done" for job in J._JOBS.values()) == 1
    assert "p" not in J._DRAINING


def test_drain_timeout_is_bounded_and_recorded(monkeypatch):
    _patch_no_live(monkeypatch)
    monkeypatch.setattr(settings, "review_idle_sessions", True, raising=False)
    monkeypatch.setattr(J, "REVIEW_JOB_TIMEOUT_SEC", 0.01)
    _patch_pages(monkeypatch, [])

    async def pending(_pid):
        return [{"id": "slow", "project_id": "p", "_review_mode": "rating"}]

    calls = 0

    async def run_idle(*_args):
        nonlocal calls
        calls += 1
        await asyncio.sleep(10)

    monkeypatch.setattr(gstore, "findings_pending_review", pending)
    monkeypatch.setattr(J, "_run_idle", run_idle)
    started = time.monotonic()

    asyncio.run(J._drain({"id": "p"}))

    assert calls == J.REVIEW_ATTEMPT_CAP
    assert time.monotonic() - started < 1.0
    assert len(J._JOBS) == J.REVIEW_ATTEMPT_CAP
    assert {job["error"] for job in J._JOBS.values()} == {"TimeoutError"}


def test_resume_still_has_project_cap(monkeypatch):
    """新增后置策略不能绕过原有 restart grace+cap；每次启动最多三个项目。"""
    from backend.ctfagent import db as dbmod
    from backend.ctfagent import projects as projects_mod

    now = time.time()
    project_ids = [f"p{i}" for i in range(20)]

    class FakeDb:
        async def fetchall(self, sql, *args, **kwargs):
            if "FROM projects" in sql:
                return [{"id": pid, "status": "idle"} for pid in project_ids]
            return []

        async def fetchone(self, sql, args=(), **kwargs):
            return {"e": now - 10}

    async def pending(_pid):
        return [{"id": "f", "_review_mode": "rating"}]

    async def get_project(pid):
        return {"id": pid}

    async def no_sleep(*_args):
        return None

    scheduled: list[str] = []
    monkeypatch.setattr(dbmod, "db", FakeDb())
    monkeypatch.setattr(gstore, "findings_pending_review", pending)
    monkeypatch.setattr(projects_mod, "get_project", get_project)
    monkeypatch.setattr(J, "schedule_drain", lambda project: scheduled.append(project["id"]))
    monkeypatch.setattr(settings, "review_resume_max_projects", 3, raising=False)
    monkeypatch.setattr(settings, "review_resume_grace_sec", 1800, raising=False)
    monkeypatch.setattr(J.asyncio, "sleep", no_sleep)

    asyncio.run(J.resume_pending_reviews())

    assert scheduled == ["p0", "p1", "p2"]
