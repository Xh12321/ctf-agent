"""生产模式赛道总闸：CTF（objective=flag）默认不自动拉后台复核/评级/漏洞页。

覆盖：
- 配置默认值（CTF false / 非 CTF true）与环境变量覆盖；
- session 的四个守卫入口（_kick_review / _review_loop / _spawn_review_batch /
  _schedule_pages）：任一入口先被调用，都不会再泄漏 review/page 任务；
- report_finding 之后同步写页入口（ensure_pi_page -> compose_pi_page）在 CTF 下不调模型；
- SRC/红队仍按原行为自动复核与写页；显式开关能重新打开 CTF；
- 反复唤醒不泄漏任务。
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from .. import projects as projects_mod
from ..config import Settings, settings
from ..graph import store as gstore
from ..report import pi_finding_page as pages
from ..review import flags as review_flags
from ..review import jobs as review_jobs
from . import pi_runtime
from .session import ProjectAgent


def _clear_state() -> None:
    review_jobs._JOBS.clear()
    review_jobs._ACTIVE.clear()
    review_jobs._AUTO_ATTEMPTS.clear()
    review_jobs._DRAINING.clear()
    pages._SCHEDULED.clear()
    pages._FAILED.clear()
    pages._PAGE_TASKS.clear()


@pytest.fixture(autouse=True)
def pinned_track_switches(monkeypatch):
    """钉住赛道默认，避免宿主 .env/环境变量把测试结果带偏。"""
    _clear_state()
    monkeypatch.setattr(settings, "review_auto_ctf", False)
    monkeypatch.setattr(settings, "review_auto_nonctf", True)
    monkeypatch.setattr(settings, "finding_page_auto_ctf", False)
    monkeypatch.setattr(settings, "finding_page_auto_nonctf", True)
    yield
    _clear_state()


def _agent(objective: str, *, pid: str = "p-gate") -> ProjectAgent:
    """绕过 __init__ 的轻量 ProjectAgent：只装配 review/page 守卫需要的字段。"""
    agent = object.__new__(ProjectAgent)
    agent.project_id = pid
    agent.objective = objective
    agent.project = {"id": pid, "config": {"objective": objective}}
    agent.ctx = SimpleNamespace(project=agent.project, run_id="r-gate", task_subagents=[])
    agent._stopped = False
    agent._review_wake = asyncio.Event()
    agent._review_lock = asyncio.Lock()
    agent._review_task = None
    agent._page_task = None
    agent._review_jobs = set()
    return agent


async def _hang(*_args, **_kwargs):
    await asyncio.Event().wait()


# ---------------------------------------------------------------------------
# 配置默认值与 env 覆盖
# ---------------------------------------------------------------------------

def test_track_defaults_ctf_off_nonctf_on() -> None:
    assert review_flags.review_auto_enabled("flag") is False
    assert review_flags.review_auto_enabled("ctf") is False
    assert review_flags.finding_page_auto_enabled("flag") is False
    for objective in ("src", "redteam", "agent", "getshell", None):
        assert review_flags.review_auto_enabled(objective) is True
        assert review_flags.finding_page_auto_enabled(objective) is True


def test_env_can_open_ctf_and_close_nonctf(monkeypatch) -> None:
    monkeypatch.setenv("CTF_AGENT_REVIEW_AUTO_CTF", "true")
    monkeypatch.setenv("CTF_AGENT_FINDING_PAGE_AUTO_CTF", "1")
    monkeypatch.setenv("CTF_AGENT_REVIEW_AUTO_NONCTF", "off")
    monkeypatch.setenv("CTF_AGENT_FINDING_PAGE_AUTO_NONCTF", "false")
    cfg = Settings()
    assert cfg.review_auto_ctf is True
    assert cfg.finding_page_auto_ctf is True
    assert cfg.review_auto_nonctf is False
    assert cfg.finding_page_auto_nonctf is False


def test_explicit_switch_reopens_ctf(monkeypatch) -> None:
    monkeypatch.setattr(settings, "review_auto_ctf", True)
    monkeypatch.setattr(settings, "finding_page_auto_ctf", True)
    assert review_flags.review_auto_enabled("flag") is True
    assert review_flags.finding_page_auto_enabled("flag") is True


# ---------------------------------------------------------------------------
# CTF：session 四个入口都不拉起任务
# ---------------------------------------------------------------------------

def test_ctf_kick_and_schedule_leave_no_task() -> None:
    async def go():
        agent = _agent("flag")
        agent._kick_review()
        agent._ensure_review_loop()
        agent._schedule_pages()
        await asyncio.sleep(0)
        return agent

    agent = asyncio.run(go())
    assert agent._review_task is None
    assert agent._page_task is None
    assert agent._review_jobs == set()
    assert pages._PAGE_TASKS == set()
    assert review_jobs.list_active() == []


def test_ctf_spawn_batch_never_reads_pending_or_claims(monkeypatch) -> None:
    pending = AsyncMock(return_value=[{"id": "f1", "_review_mode": "both"}])
    promote = AsyncMock(return_value=0)
    claim = AsyncMock(return_value={"id": "job-ctf"})
    monkeypatch.setattr(gstore, "findings_pending_review", pending)
    monkeypatch.setattr(gstore, "promote_orphan_vuln_nodes", promote)
    monkeypatch.setattr(review_jobs, "try_claim", claim)

    async def go():
        return await _agent("flag")._spawn_review_batch({})

    assert asyncio.run(go()) == 0
    pending.assert_not_awaited()
    promote.assert_not_awaited()
    claim.assert_not_called()


def test_ctf_report_finding_keeps_row_without_review_or_page(monkeypatch) -> None:
    """模拟 tools.report_finding 入库后的两个副作用：唤醒复核 + 同步写页。"""
    row = {
        "id": "f1",
        "project_id": "p-gate",
        "title": "flag 泄露",
        "evidence": "GET /admin -> 200 body=flag{demo}",
        "secondary_verified": 0,
    }
    query = AsyncMock(return_value="{}")
    monkeypatch.setattr(pi_runtime, "query_text", query)
    monkeypatch.setattr(pages.db, "fetchone", AsyncMock(return_value=dict(row)))
    monkeypatch.setattr(pages.db, "execute", AsyncMock(return_value=None))
    # 把持久化开关置成「不需要二次验证」，让写页分支真的走到 compose 守卫。
    monkeypatch.setattr(
        review_flags, "get_review_flags",
        lambda: {"secondary_verify": False, "redteam_rating": False},
    )

    async def go():
        agent = _agent("flag")
        agent.ctx.wake_finding_review = agent._kick_review
        agent.ctx.wake_finding_review()
        got = await pages.ensure_pi_page(agent.project_id, dict(row), project=agent.project)
        return agent, got

    agent, got = asyncio.run(go())
    assert got["evidence"] == row["evidence"]  # 证据不被删
    assert not pages.has_pi_page(got)
    assert agent._review_task is None
    assert agent._review_jobs == set()
    assert review_jobs.list_active() == []
    query.assert_not_awaited()
    pages.db.execute.assert_not_awaited()


def test_ctf_compose_page_refuses_before_model(monkeypatch) -> None:
    monkeypatch.setattr(settings, "report_ai", True)
    query = AsyncMock(return_value="{}")
    monkeypatch.setattr(pi_runtime, "query_text", query)

    async def go():
        return await pages.compose_pi_page(
            {"id": "f1"}, project={"id": "p", "config": {"objective": "flag"}},
        )

    assert asyncio.run(go()) == {}
    query.assert_not_awaited()


def test_ctf_fill_pages_skips_before_query(monkeypatch) -> None:
    fetchall = AsyncMock(return_value=[])
    monkeypatch.setattr(pages.db, "fetchall", fetchall)

    async def go():
        return await pages.fill_missing_pi_pages(
            "p-gate", project={"id": "p-gate", "config": {"objective": "flag"}},
        )

    assert asyncio.run(go()) == 0
    fetchall.assert_not_awaited()


def test_ctf_schedule_page_creates_no_write_task(monkeypatch) -> None:
    monkeypatch.setattr(
        projects_mod, "get_project",
        AsyncMock(return_value={"id": "p-gate", "config": {"objective": "flag"}}),
    )
    monkeypatch.setattr(
        pages.db, "fetchone",
        AsyncMock(return_value={
            "id": "f1", "project_id": "p-gate",
            "secondary_verified": 1, "verification_status": "verified",
        }),
    )
    ensure = AsyncMock()
    monkeypatch.setattr(pages, "ensure_pi_page", ensure)

    async def go():
        pages.schedule_pi_page("p-gate", "f1")
        tasks = list(pages._PAGE_TASKS)
        assert tasks
        await asyncio.gather(*tasks)

    asyncio.run(go())
    ensure.assert_not_awaited()
    assert pages.page_activity("f1") == "idle"


def test_ctf_repeated_wakes_never_leak_tasks(monkeypatch) -> None:
    pending = AsyncMock(return_value=[{"id": "f1", "_review_mode": "both"}])
    monkeypatch.setattr(gstore, "findings_pending_review", pending)

    async def go():
        agent = _agent("flag")
        for _ in range(5):
            agent._kick_review()
            agent._schedule_pages()
            await asyncio.sleep(0)
        return agent

    agent = asyncio.run(go())
    assert agent._review_task is None and agent._page_task is None
    assert agent._review_jobs == set()
    assert pages._PAGE_TASKS == set()
    assert review_jobs.list_active() == []
    pending.assert_not_awaited()


# ---------------------------------------------------------------------------
# 显式打开 CTF：恢复复核/页面
# ---------------------------------------------------------------------------

def test_ctf_explicit_switch_restores_review_and_page(monkeypatch) -> None:
    monkeypatch.setattr(settings, "review_auto_ctf", True)
    monkeypatch.setattr(settings, "finding_page_auto_ctf", True)

    async def go():
        agent = _agent("flag")
        agent._review_loop = _hang
        agent._fill_pages_bg = _hang
        agent._kick_review()
        agent._schedule_pages()
        assert agent._review_task is not None
        assert agent._page_task is not None
        for task in (agent._review_task, agent._page_task):
            task.cancel()
        await asyncio.gather(agent._review_task, agent._page_task, return_exceptions=True)

    asyncio.run(go())


def test_review_loop_exits_when_switch_turns_off(monkeypatch) -> None:
    monkeypatch.setattr(settings, "review_auto_ctf", True)

    async def go():
        agent = _agent("flag")
        agent._spawn_review_batch = AsyncMock(return_value=0)
        agent._announce_review_live = AsyncMock(return_value=None)
        agent._schedule_pages = lambda: None
        task = asyncio.create_task(agent._review_loop())
        await asyncio.sleep(0)  # 进入 _review_wake.wait()
        monkeypatch.setattr(settings, "review_auto_ctf", False)
        agent._kick_review()    # 唤醒后看到守卫，直接退出
        await asyncio.wait_for(task, timeout=1)
        assert task.done() and not task.cancelled()

    asyncio.run(go())


# ---------------------------------------------------------------------------
# SRC/红队：保持现有自动复核与页面
# ---------------------------------------------------------------------------

def test_nonctf_kick_review_starts_loop() -> None:
    async def go():
        agent = _agent("redteam")
        agent._review_loop = _hang
        agent._kick_review()
        assert agent._review_task is not None
        agent._review_task.cancel()
        await asyncio.gather(agent._review_task, return_exceptions=True)

    asyncio.run(go())


def test_nonctf_still_auto_reviews(monkeypatch) -> None:
    finding = {"id": "f1", "_review_mode": "secondary", "title": "sqli"}
    monkeypatch.setattr(gstore, "findings_pending_review", AsyncMock(return_value=[finding]))
    monkeypatch.setattr(gstore, "promote_orphan_vuln_nodes", AsyncMock(return_value=0))
    monkeypatch.setattr(review_jobs, "try_claim", lambda *_a, **_k: {"id": "job-src"})
    monkeypatch.setattr(
        review_flags, "get_review_flags",
        lambda: {"secondary_verify": True, "redteam_rating": True},
    )
    ran: list[tuple[str, str]] = []

    async def go():
        agent = _agent("src")

        async def fake_job(item, mode, attempts):
            ran.append((item["id"], mode))

        agent._review_job = fake_job
        n = await agent._spawn_review_batch({})
        await asyncio.sleep(0.05)
        return agent, n

    agent, n = asyncio.run(go())
    assert n == 1
    assert ran == [("f1", "secondary")]
    assert agent._review_jobs == set()
    assert review_jobs.list_active() == []


def test_nonctf_compose_page_still_calls_model(monkeypatch) -> None:
    monkeypatch.setattr(settings, "report_ai", True)
    payload = json.dumps({
        "summary": "入口回显参数。",
        "impact": "已证明可读配置。",
        "rating": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "repro": "1. 请求入口\n2. 回显参数\n3. 读配置\n4. 判定成功",
        "fix": "收紧入口鉴权。",
    })
    query = AsyncMock(return_value=payload)
    monkeypatch.setattr(pi_runtime, "query_text", query)

    async def go():
        return await pages.compose_pi_page(
            {"id": "f1", "title": "t"}, project={"id": "p", "config": {"objective": "src"}},
        )

    spec = asyncio.run(go())
    query.assert_awaited_once()
    assert spec["report_summary"] == "入口回显参数。"
    assert spec["report_fix"] == "收紧入口鉴权。"
