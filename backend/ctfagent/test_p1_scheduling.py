"""P1 执行调度：真实 async 行为回归（fake PiSession，不做源码字符串断言）。"""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path
from types import MethodType, SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import session as session_mod  # noqa: E402
from backend.ctfagent.agents import tools as tools_mod  # noqa: E402
from backend.ctfagent.agents.session import ProjectAgent  # noqa: E402
from backend.ctfagent.config import settings  # noqa: E402
from backend.ctfagent.engine import loop as loop_mod  # noqa: E402
from backend.ctfagent.engine import turn_close  # noqa: E402


@pytest.fixture()
def events(monkeypatch):
    rows = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        rows.append((kind, dict(payload or {})))

    monkeypatch.setattr(session_mod, "emit", fake_emit)
    monkeypatch.setattr(tools_mod, "emit", fake_emit)

    async def no_pending(_project_id):
        return []

    monkeypatch.setattr(
        "backend.ctfagent.graph.store.findings_pending_secondary", no_pending,
    )
    monkeypatch.setattr(turn_close, "WORKER_ABORT_GRACE_SEC", 0.1)
    return rows


class _FakePi:
    """带并发探针与活动心跳的池化 PiSession。"""

    def __init__(self, owner, role: str) -> None:
        self.owner = owner
        self.role = role
        self.tool_uses = 0
        self.prompt_rounds = 0
        self.last_prompt_at = 0.0
        self._last_activity_mono = 0.0
        self.on_activity = None
        self.run_id = ""
        self.provider = "fake"
        self.model = "fake"
        self.proc = None
        self.closed = False
        self.abort_count = 0
        self.abort_event = asyncio.Event()
        self.in_prompt = False
        self.max_active = 0
        self.concurrent_prompt_errors = 0
        self.prompts: list[str] = []

    def alive(self) -> bool:
        return not self.closed

    async def abort(self) -> None:
        self.abort_count += 1
        self.abort_event.set()

    async def close(self) -> None:
        self.closed = True
        self.abort_event.set()

    async def prompt(self, instruction: str, *, timeout: float = 0) -> str:
        del timeout
        if self.in_prompt:
            self.concurrent_prompt_errors += 1
            raise AssertionError(f"concurrent prompt on {self.role}")
        self.in_prompt = True
        self.max_active += 1
        self.owner.max_role_active[self.role] = max(
            self.owner.max_role_active[self.role], self.max_active,
        )
        self.prompts.append(instruction)
        self.prompt_rounds += 1
        self.last_prompt_at = time.monotonic()
        self._last_activity_mono = self.last_prompt_at
        try:
            return await self.owner.dispatch(self.role, instruction, self)
        finally:
            self.max_active -= 1
            self.in_prompt = False


class _Harness:
    def __init__(self, dispatch, roles=("recon",)) -> None:
        self.dispatch = dispatch
        self.roles = list(roles)
        self.max_role_active = {role: 0 for role in ("lead", *self.roles)}
        self.sessions: dict[str, _FakePi] = {}
        self.created_sessions: list[_FakePi] = []
        self.agent = self._make_agent()

    def _make_agent(self) -> ProjectAgent:
        agent = object.__new__(ProjectAgent)
        agent.project_id = "p1-scheduling"
        agent.workspace_dir = "/tmp/p1-scheduling"
        agent.objective = "flag"
        agent.binary_mode = False
        agent.benchmark_mode = True
        agent._roles = {
            role: {"prompt": ""}
            for role in ("lead", "recon", "web-exploit", "rce-hunt", "flag-hunt")
        }
        agent._sessions = []
        agent._pi_pool = {}
        agent._pi_locks = {}
        agent._prompt_locks = {}
        agent._hunt_tasks = set()
        agent._stopped = False
        agent._connected = True
        agent.last_session_id = None
        agent.ctx = SimpleNamespace(
            project={"id": "p1-scheduling", "config": {}},
            objective="flag",
            run_id="run-p1",
            task_subagents=[],
            delegated_tasks=[],
            fanout_roles=list(self.roles),
            goal_reached=False,
            cmd_inflight=0,
            mark_activity=lambda: None,
        )
        agent._lead_system = lambda: "lead system"
        agent._role_system = lambda role: f"{role} system"
        agent._kick_review = lambda: None
        agent._ensure_review_loop = lambda: None

        async def refresh():
            return None

        async def begin_fresh(*, connect=True):
            agent._connected = bool(connect)

        async def reap(*, used_roles=None):
            del used_roles

        async def acquire(role, _system_prompt):
            sess = agent._pi_pool.get(role)
            if sess is None:
                sess = _FakePi(self, role)
                self.created_sessions.append(sess)
                self.sessions[role] = sess
                agent._pi_pool[role] = sess
                agent._sessions.append(sess)
            return sess

        agent._refresh_focus_graph = refresh
        agent.begin_fresh_session = begin_fresh
        agent._reap_idle_workers = reap
        agent._acquire_pi = acquire
        return agent


def _delegate_tool(agent):
    return {
        item._ctfagent_name: item
        for item in tools_mod.build_ctfagent_tools(agent.ctx)
    }["delegate"]


def test_delegate_is_consumed_and_collected_in_same_turn(events):
    async def scenario():
        delegated_done = asyncio.Event()

        async def dispatch(role, instruction, sess):
            if role == "lead":
                result = await _delegate_tool(agent)({
                    "role": "recon",
                    "task": "本回合检查备份下载入口并返回证据",
                })
                assert "本回合" in result["content"][0]["text"]
                # 旧实现会在这里死等：只有下一回合才会消费队列。
                await asyncio.wait_for(delegated_done.wait(), timeout=0.5)
                return "lead-result"
            sess.tool_uses += 1
            if "本回合新增" in instruction:
                delegated_done.set()
                return "delegated-result"
            return "baseline-result"

        harness = _Harness(dispatch)
        agent = harness.agent
        result = await asyncio.wait_for(agent.run_turn("do work"), timeout=1)
        assert "lead-result" in result["text"]
        assert "baseline-result" in result["text"]
        assert "delegated-result" in result["text"]
        assert result["tool_uses"] == 2
        assert agent.ctx.delegated_tasks == []
        # Explore：同一 Intent 一个 fresh 会话，但任务仍按顺序执行。
        explore_sessions = [s for s in harness.created_sessions if s.role == "recon"]
        assert len(explore_sessions) == 2
        assert sum(s.prompt_rounds for s in explore_sessions) == 2
        assert explore_sessions[0].closed
        assert sum(s.concurrent_prompt_errors for s in explore_sessions) == 0
        assert any("本回合指派结果已收集" in str(p) for kind, p in events if kind == "log")

    asyncio.run(scenario())


def test_same_role_delegates_reuse_one_session_serially(events):
    async def scenario():
        release_baseline = asyncio.Event()
        all_done = asyncio.Event()
        order = []
        delegate = None

        async def dispatch(role, instruction, sess):
            nonlocal delegate
            if role == "lead":
                delegate = _delegate_tool(agent)
                await delegate({"role": "recon", "task": "第一条串行委派检查下载参数"})
                await delegate({"role": "recon", "task": "第二条串行委派复核响应证据"})
                await asyncio.sleep(0.03)
                release_baseline.set()
                await asyncio.wait_for(all_done.wait(), timeout=0.5)
                return "lead-serial"
            sess.tool_uses += 1
            if "本回合新增" not in instruction:
                order.append("baseline")
                await release_baseline.wait()
                return "baseline-done"
            name = "first" if "第一条" in instruction else "second"
            order.append(name)
            if len(order) == 3:
                all_done.set()
            return f"{name}-done"

        harness = _Harness(dispatch)
        agent = harness.agent
        result = await asyncio.wait_for(agent.run_turn("serial work"), timeout=1)
        assert order == ["baseline", "first", "second"]
        # 三条串行 Explore 各自 fresh，绝不并发同一角色 prompt。
        explore_sessions = [s for s in harness.created_sessions if s.role == "recon"]
        assert len(explore_sessions) == 3
        assert sum(s.prompt_rounds for s in explore_sessions) == 3
        assert all(s.closed for s in explore_sessions[:-1])
        recon = explore_sessions[-1]
        assert recon.max_active == 0  # prompt finally 后归零；并发峰值见下一行
        assert harness.max_role_active["recon"] == 1
        assert sum(s.concurrent_prompt_errors for s in harness.created_sessions) == 0
        assert "first-done" in result["text"] and "second-done" in result["text"]
        assert result["tool_uses"] == 3  # 累计计数必须按每次 prompt 的增量收集
        assert agent.ctx.delegated_tasks == []

    asyncio.run(scenario())


def test_active_worker_is_not_killed_at_idle_grace(events, monkeypatch):
    monkeypatch.setattr(settings, "worker_after_lead_idle_sec", 0.05, raising=False)
    monkeypatch.setattr(settings, "worker_after_lead_max_sec", 0.5, raising=False)

    async def scenario():
        started = asyncio.Event()
        lead_done = asyncio.Event()
        release = asyncio.Event()

        async def dispatch(role, instruction, sess):
            if role == "lead":
                lead_done.set()
                return "lead-fast"
            started.set()
            sess.tool_uses += 1
            while not release.is_set() and not sess.abort_event.is_set():
                if sess.on_activity:
                    sess.on_activity()
                await asyncio.sleep(0.01)
            return "active-worker-finished"

        harness = _Harness(dispatch)
        agent = harness.agent
        turn = asyncio.create_task(agent.run_turn("active work"))
        await asyncio.wait_for(started.wait(), timeout=0.2)
        await asyncio.wait_for(lead_done.wait(), timeout=0.2)
        await asyncio.sleep(0.14)  # 明显超过 idle grace，但一直有 RPC 活动
        assert not turn.done()
        assert harness.sessions["recon"].abort_count == 0
        release.set()
        result = await asyncio.wait_for(turn, timeout=0.3)
        assert "active-worker-finished" in result["text"]
        assert harness.sessions["recon"].abort_count == 0

    asyncio.run(scenario())


def test_hung_worker_closes_promptly_after_idle_grace(events, monkeypatch):
    monkeypatch.setattr(settings, "worker_after_lead_idle_sec", 0.06, raising=False)
    monkeypatch.setattr(settings, "worker_after_lead_max_sec", 1.0, raising=False)

    async def scenario():
        started = asyncio.Event()

        async def dispatch(role, instruction, sess):
            if role == "lead":
                return "lead-fast"
            started.set()
            await sess.abort_event.wait()  # 永久无活动，直到调度器 abort
            return "hung-worker-aborted"

        harness = _Harness(dispatch)
        agent = harness.agent
        t0 = time.monotonic()
        turn = asyncio.create_task(agent.run_turn("hung work"))
        await asyncio.wait_for(started.wait(), timeout=0.2)
        result = await asyncio.wait_for(turn, timeout=0.4)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.4
        assert harness.sessions["recon"].abort_count >= 1
        assert "lead-fast" in result["text"]
        assert all(task.done() for task in agent._hunt_tasks)

    asyncio.run(scenario())


def test_active_worker_outlives_legacy_max_grace(events, monkeypatch):
    monkeypatch.setattr(settings, "worker_after_lead_idle_sec", 0.04, raising=False)
    monkeypatch.setattr(settings, "worker_after_lead_max_sec", 0.14, raising=False)

    async def scenario():
        release = asyncio.Event()

        async def dispatch(role, instruction, sess):
            if role == "lead":
                return "lead-fast"
            sess.tool_uses += 1
            while not release.is_set() and not sess.abort_event.is_set():
                if sess.on_activity:
                    sess.on_activity()
                await asyncio.sleep(0.01)
            return "active-finished-after-legacy-max"

        harness = _Harness(dispatch)
        agent = harness.agent
        turn = asyncio.create_task(agent.run_turn("bounded work"))
        await asyncio.sleep(0.22)  # 超过旧 140ms 总宽限，活跃 worker 仍应正常完成
        assert not turn.done()
        assert harness.sessions["recon"].abort_count == 0
        release.set()
        result = await asyncio.wait_for(turn, timeout=0.4)
        assert harness.sessions["recon"].abort_count == 0
        assert "active-finished-after-legacy-max" in result["text"]

    asyncio.run(scenario())


def test_pi_busy_does_not_close_or_fallback(events, monkeypatch):
    async def scenario():
        async def dispatch(_role, _instruction, _sess):
            return "unused"

        harness = _Harness(dispatch)
        agent = harness.agent
        sess = await agent._acquire_pi("web-exploit", "system")

        async def busy(_instruction, *, timeout=0):
            del timeout
            raise RuntimeError("pi session busy")

        sess.prompt = busy

        def forbidden_fallback(*_args, **_kwargs):
            raise AssertionError("busy must not trigger model fallback")

        monkeypatch.setattr(agent, "_fallback_to_deepseek", forbidden_fallback)
        with pytest.raises(RuntimeError, match="pi session busy"):
            await agent._run_one("web-exploit", "system", "work")
        assert not sess.closed
        assert agent._pi_pool["web-exploit"] is sess

    asyncio.run(scenario())


def test_abort_before_ack_is_cancel_not_model_failure(events, monkeypatch):
    async def scenario():
        async def dispatch(_role, _instruction, _sess):
            return "unused"

        harness = _Harness(dispatch)
        agent = harness.agent
        sess = await agent._acquire_pi("web-exploit", "system")

        async def rejected(_instruction, *, timeout=0):
            del timeout
            sess._ctf_cancel_requested = True
            raise RuntimeError("pi prompt rejected: ACK success=false")

        sess.prompt = rejected

        def forbidden_fallback(*_args, **_kwargs):
            raise AssertionError("abort ACK must not trigger model fallback")

        monkeypatch.setattr(agent, "_fallback_to_deepseek", forbidden_fallback)
        with pytest.raises(asyncio.CancelledError):
            await agent._run_one("web-exploit", "system", "work")
        assert not sess.closed
        assert agent._pi_pool["web-exploit"] is sess

    asyncio.run(scenario())


class _StubbornAgent:
    def __init__(self) -> None:
        self.project_id = ""
        self.ctx = SimpleNamespace(task_subagents=[], cmd_inflight=0)
        self._hunt_tasks = set()
        self.calls = 0
        self.interrupts = 0
        self.restarts = 0
        self.cancel_seen = asyncio.Event()
        self.release = asyncio.Event()
        self.current = None
        self.ctx_ids = []

    async def run_turn(self, instruction, **_kwargs):
        self.calls += 1
        self.ctx_ids.append(id(self.ctx))
        self.current = asyncio.current_task()
        self._hunt_tasks = {self.current}
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            self.cancel_seen.set()
            # 模拟不响应 cancel 的旧回合；清理确认时间内一直不终结。
            await self.release.wait()
            raise

    async def interrupt(self, *, halt=True):
        del halt
        self.interrupts += 1

    async def restart_hunt_sessions(self, *, connect=True):
        del connect
        self.restarts += 1


def test_unresponsive_cancel_cannot_take_normal_next_turn_path(events, monkeypatch):
    monkeypatch.setattr(settings, "turn_cleanup_join_sec", 0.02, raising=False)

    async def scenario():
        agent = _StubbornAgent()
        try:
            try:
                await loop_mod._run_turn_guarded(agent, "first", 0.01)
            except asyncio.TimeoutError:
                # 旧引擎的下一轮入口；TurnCleanupError 绝不能落到这里。
                await agent.run_turn("next-turn-must-not-run")
            except loop_mod.TurnCleanupError:
                pass
            else:
                raise AssertionError("unresponsive cancel must not return successfully")
            assert agent.calls == 1
            assert len(agent.ctx_ids) == 1
            assert agent.cancel_seen.is_set()
            assert agent.interrupts == 1
            assert agent.restarts == 1
            assert agent.current is not None and not agent.current.done()
        finally:
            agent.release.set()
            if agent.current is not None:
                await asyncio.wait({agent.current}, timeout=0.2)

    asyncio.run(scenario())


class _ResponsiveAgent(_StubbornAgent):
    async def run_turn(self, instruction, **_kwargs):
        self.calls += 1
        self.ctx_ids.append(id(self.ctx))
        self.current = asyncio.current_task()
        self._hunt_tasks = set()
        if self.calls > 1:
            return {"text": "fresh-turn", "tool_uses": 0, "task_subagents": []}
        await asyncio.Future()


def test_timeout_can_continue_only_after_old_task_and_restart_finish(events, monkeypatch):
    monkeypatch.setattr(settings, "turn_cleanup_join_sec", 0.1, raising=False)

    async def scenario():
        agent = _ResponsiveAgent()
        with pytest.raises(asyncio.TimeoutError):
            await loop_mod._run_turn_guarded(agent, "first", 0.01)
        first = agent.current
        assert first.done()
        assert agent.restarts == 1
        result = await loop_mod._run_turn_guarded(agent, "second", 0.2)
        assert result["text"] == "fresh-turn"
        assert agent.calls == 2
        assert agent.restarts == 1

    asyncio.run(scenario())
