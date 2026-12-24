"""record_memory 后台化、src-hunt 注册与 foothold 热会话回归。"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from ..agents import prompts as P
from . import loop as L


@pytest.mark.asyncio
async def test_record_memory_slow_distill_is_not_cancelled_at_project_exit():
    from ..memory import evolve as E

    summarized = asyncio.Event()
    started = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def summarize(*_args, **_kwargs):
        # 必要的本地 episode checkpoint 已完成，模型蒸馏转到进程级队列继续。
        summarized.set()
        return {"version": 7, "outcome": "won"}

    async def slow_distill(**_kwargs):
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        finished.set()
        return {"distilled": True}

    pid = "p-memory-slow"
    try:
        with (
            patch.object(L.gstore, "get_graph", new=AsyncMock(return_value={"nodes": []})),
            patch.object(L.memory, "summarize_run", new=summarize),
            patch.object(E, "episode_qualifies_for_evolve", return_value=True),
            patch.object(E, "evolve_after_run", new=slow_distill),
            patch.object(L, "emit", new=AsyncMock()),
        ):
            before = time.monotonic()
            await asyncio.wait_for(
                L._record_memory({"id": pid}, pid, True, 4, "done", "r-memory"), 0.1,
            )
            assert time.monotonic() - before < 0.05
            view = L._MEMORY_QUEUES[pid]
            await asyncio.wait_for(started.wait(), 0.1)
            assert summarized.is_set()
            assert view.in_flight

            before = time.monotonic()
            await asyncio.wait_for(L._finish_record_memory(pid, timeout=0.01), 0.3)
            assert time.monotonic() - before < 0.3
            # 项目收尾返回后最终蒸馏仍在后台跑：不取消、不丢最终快照。
            assert not cancelled.is_set()
            assert pid not in L._MEMORY_QUEUES
            release.set()
            await asyncio.wait_for(finished.wait(), 1.0)
            assert not cancelled.is_set()
    finally:
        await L.drain_memory_queue(timeout=0)


@pytest.mark.asyncio
async def test_memory_queue_is_bounded_and_latest_final_checkpoint_wins():
    pid = "p-memory-coalesce"
    calls: list[tuple[int, bool]] = []
    active = 0
    max_active = 0
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def record(**job):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        calls.append((job["turn"], job["goal"]))
        try:
            if job["turn"] == 1:
                first_started.set()
                await release_first.wait()
        finally:
            active -= 1

    try:
        with patch.object(L, "_record_memory_impl", new=record):
            await L._record_memory({"id": pid}, pid, False, 1, "old", "r-old")
            await asyncio.wait_for(first_started.wait(), 0.3)
            await L._record_memory({"id": pid}, pid, False, 2, "superseded", "r-mid")
            await L._record_memory({"id": pid}, pid, True, 3, "final", "r-final")
            view = L._MEMORY_QUEUES[pid]
            assert view.queued == 1
            assert view._pending["turn"] == 3
            assert view.in_flight
            # 项目收尾只短等：不取消 turn=1 的在飞任务，最终快照排队等它结束。
            await asyncio.wait_for(L._finish_record_memory(pid, timeout=0.05), 0.4)
            release_first.set()
            assert await view.queue.drain(timeout=5.0) is True
        # 中间的 turn=2 被合并，最终 goal=True/turn=3 最后执行。
        assert calls == [(1, False), (3, True)]
        assert max_active == 1
    finally:
        await L.drain_memory_queue(timeout=0)


@pytest.mark.asyncio
async def test_memory_save_failure_logs_and_does_not_escape():
    events: list[dict] = []

    async def emit(_pid, kind, payload=None, **_kwargs):
        events.append({"kind": kind, **dict(payload or {})})

    with (
        patch.object(L.gstore, "get_graph", new=AsyncMock(side_effect=RuntimeError("db read-only"))),
        patch.object(L, "emit", new=emit),
    ):
        await L._record_memory_impl({}, "p-memory-error", False, 2, "x", "r-error")
    assert any(
        row["kind"] == "log" and row.get("level") == "warn"
        and "db read-only" in row.get("message", "")
        for row in events
    )


def _fanout_agent(roles: list[str]):
    from ..agents.session import ProjectAgent

    agent = object.__new__(ProjectAgent)
    agent.objective = "flag"
    agent.binary_mode = False
    agent.benchmark_mode = True
    agent._roles = P.build_subagents("flag", raw_capability=True)
    agent.ctx = SimpleNamespace(fanout_roles=list(roles))
    # 只读哨兵：角色过滤绝不能清 shell/channel/Pi 池。
    agent.shell_channels = {"entry": object()}
    agent._pi_pool = {"web-exploit": object(), "rce-hunt": object()}
    return agent


def test_flag_registers_src_hunt_with_flag_specific_prompt():
    agents = P.build_subagents("flag", raw_capability=True)
    assert "src-hunt" in agents
    prompt = agents["src-hunt"]["prompt"]
    assert "源码与配置审计" in prompt
    assert "report_flag" in prompt
    assert "多 flag 未齐" in prompt
    assert "不要 report_flag" not in prompt
    assert "命令执行后 report_shell 收工" not in prompt


def test_second_angle_and_attachment_src_hunt_survive_session_filter():
    second = P.second_angle_roles(["web-exploit", "recon"])
    assert second == ["src-hunt"]
    agent = _fanout_agent(["web-exploit", *second])
    pool = agent._pi_pool
    channels = agent.shell_channels
    assert agent._fanout_roles() == ["web-exploit", "src-hunt"]
    assert agent._pi_pool == pool and agent.shell_channels == channels

    attachment = P.attachment_fanout_roles(
        ["web-exploit", "recon", "flag-hunt"], category="web",
    )
    assert "src-hunt" in attachment
    agent = _fanout_agent(attachment)
    assert "src-hunt" in agent._fanout_roles()


def test_delegate_accepts_src_hunt_as_known_flag_role(tmp_path):
    from ..agents.context import AgentContext
    from ..agents.tools import build_ctfagent_tools
    from ..exec.guard import Guard
    from ..scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="p-src-delegate", workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope),
    )
    ctx.project = {"id": "p-src-delegate", "config": {}}
    ctx.objective = "flag"
    tools = {tool._ctfagent_name: tool for tool in build_ctfagent_tools(ctx)}

    async def scenario():
        return await tools["delegate"]({
            "role": "src-hunt",
            "task": "审计已泄露的 app.py 与 deploy 配置，定位 flag 路径和可利用凭证",
        })

    result = asyncio.run(scenario())
    assert not result.get("is_error")
    assert len(ctx.delegated_tasks) == 1
    item = ctx.delegated_tasks[0]
    # 角色/任务不变；2026-12 起队列项额外携带本步合约（Muteki 拆解 L1）。
    assert item["role"] == "src-hunt"
    assert item["task"] == "审计已泄露的 app.py 与 deploy 配置，定位 flag 路径和可利用凭证"
    assert item["step_id"].startswith("stp_")
    assert item["expected_observable"] and item["stop_condition"]
    assert item["coverage_key"].startswith("src-hunt:")


def test_foothold_keeps_hot_roles_drops_recon_and_guarantees_flag_hunt():
    roles = ["web-exploit", "recon", "rce-hunt", "src-hunt", "privesc", "lateral"]
    single = P.foothold_fanout_roles(roles, "flag", flag_count=1, flags_correct=0)
    assert single[0] == "flag-hunt"
    assert {"web-exploit", "rce-hunt", "src-hunt", "privesc"} <= set(single)
    assert "recon" not in single
    assert "lateral" not in single

    multi = P.foothold_fanout_roles(roles, "flag", flag_count=3, flags_correct=1)
    assert multi[0] == "flag-hunt"
    assert "lateral" in multi
    assert "recon" not in multi
    assert {"web-exploit", "rce-hunt"} <= set(multi)


def test_full_flag_still_finishes_before_foothold_fanout():
    from ..objective import flag_closure_block

    project = {"config": {"objective": "flag", "flag_count": 2}}
    graph = {"nodes": [{"type": "foothold"}]}
    assert flag_closure_block(project, graph, flags_correct=2) == ""
    state = L._completion_state(
        SimpleNamespace(ctx=SimpleNamespace(wrong_flag_cap_hit=False)),
        goal=True, exhausted=False, pause_reason=None,
    )
    assert state["goal"] is True
    assert state["project_status"] == "completed"
    assert state["run_status"] == "completed"

    source = Path(L.__file__).read_text(encoding="utf-8")
    loop_start = source.index("while pause_reason is None")
    goal_check = source.index("if agent.ctx.goal_reached:", loop_start)
    fanout = source.index("subs = foothold_fanout_roles(", goal_check)
    assert goal_check < fanout


@pytest.mark.asyncio
async def test_critic_is_nonblocking_consumed_next_turn_and_reviews_new_facts():
    from . import critic as C

    background = C.CriticBackground("p-critic-bg", "r-critic-bg")
    calls: list[int] = []
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    first_done = asyncio.Event()

    async def consult(_prompt, *, project_id=""):
        assert project_id == "p-critic-bg"
        calls.append(len(calls) + 1)
        if len(calls) == 1:
            first_started.set()
            await release_first.wait()
            first_done.set()
            return {
                "verdict": "salvageable", "repeated": [], "unexplored": [],
                "reason": "旧快照", "steer": "改查泄露配置",
            }
        return {
            "verdict": "dead_end", "repeated": [], "unexplored": [],
            "reason": "新立足点要求换路", "steer": "从现有 shell 读取配置",
        }

    kwargs = dict(
        project_id="p-critic-bg", open_intents=[], result={"text": "重复测试"},
        no_progress=3, idle_plans=0, critic_ran=0, cfg={}, turn=1,
        signals={"stalled": True, "deferred": 6, "max_repeat": 0, "why": "test"},
        graph={"nodes": []}, background=background,
    )
    try:
        with (
            patch.object(C, "consult_critic", new=consult),
            patch.object(L, "emit", new=AsyncMock()),
        ):
            before = time.monotonic()
            marker = await asyncio.wait_for(L._maybe_consult_critic(**kwargs), 0.1)
            assert time.monotonic() - before < 0.05
            assert marker == {"_background": True, "_scheduled": True}
            assert L.critic_steer_block_text(marker) == ""
            await asyncio.wait_for(first_started.wait(), 0.1)
            assert background.consume() is None

            # 同回合去重；下一回合即使仍在飞也只观察新事实，不重复请 LLM。
            duplicate = await L._maybe_consult_critic(**kwargs)
            assert duplicate == {"_background": True, "_scheduled": False}
            kwargs.update(
                turn=2, critic_ran=1,
                graph={"nodes": [{
                    "key": "foothold:shell@entry", "type": "foothold", "title": "shell",
                }]},
            )
            pending = await L._maybe_consult_critic(**kwargs)
            assert pending == {"_background": True, "_scheduled": False}
            assert calls == [1]
            assert background.review_pending

            release_first.set()
            await asyncio.wait_for(first_done.wait(), 0.1)
            await asyncio.sleep(0)
            verdict = background.consume()
            assert verdict["steer"] == "改查泄露配置"
            assert "改查泄露配置" in L.critic_steer_block_text(verdict)
            assert background.consume() is None  # 一次性结果，不能常驻或重复注入
            assert background.review_pending

            # 普通停滞信号消失后，foothold 这个新事实仍强制启动一次复核。
            kwargs.update(
                turn=3, no_progress=0,
                signals={"stalled": False, "deferred": 0, "max_repeat": 0, "why": ""},
            )
            review = await asyncio.wait_for(L._maybe_consult_critic(**kwargs), 0.1)
            assert review == {"_background": True, "_scheduled": True}
            await asyncio.sleep(0)
            assert calls == [1, 2]
            assert not background.review_pending
            await asyncio.sleep(0)
            second = background.consume()
            assert second["verdict"] == "dead_end"
            assert second["steer"] == "从现有 shell 读取配置"
    finally:
        await background.cancel()


@pytest.mark.asyncio
async def test_critic_total_timeout_is_background_and_cancel_is_bounded():
    from . import critic as C

    background = C.CriticBackground("p-critic-cancel", "r-critic-cancel")
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def never(_prompt, *, project_id=""):
        started.set()
        try:
            await asyncio.sleep(90)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    try:
        with patch.object(C, "consult_critic", new=never):
            assert background.schedule(turn=1, prompt="snapshot", timeout=0.02)
            await asyncio.wait_for(started.wait(), 0.1)
            before = time.monotonic()
            await asyncio.wait_for(background.cancel(), 0.3)
            assert time.monotonic() - before < 0.3
            await asyncio.wait_for(cancelled.wait(), 0.1)
            assert not background.has_pending
            await background.cancel()
    finally:
        await background.cancel()
