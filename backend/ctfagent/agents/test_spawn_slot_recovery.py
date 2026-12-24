"""进程闸抢槽恢复回归：

1. 项目内 Pi 槽接近上限时，回合开始 / drain delegated 前回收旧 worker 会话；
2. 旧 worker 之外的 lead / scheduled / queued / review 一律保留；
3. delegated 抢槽 TimeoutError 时记录 `_force_turn_close`，当前 slice 收口并 break，
   不把 run 判失败，已得结果保留；
4. 没有 gate failure 时不得误收口；
5. `spawn_slot_diagnostics` 只读、不改全局上限。
"""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import pi_runtime as pi_rt  # noqa: E402
from backend.ctfagent.agents import session as session_mod  # noqa: E402
from backend.ctfagent.agents import tools as tools_mod  # noqa: E402
from backend.ctfagent.agents.pi_runtime import (  # noqa: E402
    SpawnSlotTimeout,
    is_spawn_slot_timeout,
    spawn_slot_diagnostics,
    wait_spawn_slot,
)
from backend.ctfagent.agents.session import ProjectAgent  # noqa: E402


# ---------------------------------------------------------------------------
# pi_runtime：异常分类 + 只读诊断
# ---------------------------------------------------------------------------


def test_spawn_slot_timeout_is_distinguishable() -> None:
    assert issubclass(SpawnSlotTimeout, TimeoutError)
    assert is_spawn_slot_timeout(SpawnSlotTimeout("x"))
    # 字符串兜底：旧异常/跨进程序列化后仍可识别。
    assert is_spawn_slot_timeout(
        TimeoutError("Pi 进程闸等待超时（全局 32 / 项目 3），放弃拉起 flag-hunt")
    )
    assert not is_spawn_slot_timeout(RuntimeError("pi session busy"))
    assert not is_spawn_slot_timeout(TimeoutError("pi prompt exceeded"))


def test_wait_spawn_slot_raises_typed_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pi_rt, "_can_spawn", lambda _p, _r: False)

    async def scenario():
        with pytest.raises(SpawnSlotTimeout):
            await wait_spawn_slot(project_id="p-gate", role="flag-hunt", timeout=0.02)

    asyncio.run(scenario())


def test_spawn_slot_diagnostics_counts_readonly(monkeypatch: pytest.MonkeyPatch) -> None:
    from backend.ctfagent.config import settings

    monkeypatch.setattr(pi_rt, "_reap_dead", lambda: None)
    monkeypatch.setattr(pi_rt, "pi_per_project_limit", lambda: 3)
    monkeypatch.setattr(pi_rt, "pi_max_live_limit", lambda: 32)
    monkeypatch.setattr(pi_rt, "_LIVE", {
        101: ("proj-a", "lead"),
        102: ("proj-a", "web-exploit"),
        103: ("proj-a", "finding-review"),   # 复核不计 per_project
        104: ("proj-b", "lead"),
    })
    monkeypatch.setattr(pi_rt, "_RESERVED", [("proj-a", "flag-hunt")])
    limit_before = settings.pi_per_project

    diag = spawn_slot_diagnostics("proj-a")

    assert diag["per_project_limit"] == 3
    assert diag["max_live_limit"] == 32
    assert diag["live_total"] == 4
    assert diag["reserved_total"] == 1
    assert diag["project_live_workers"] == 2      # lead + web-exploit
    assert diag["project_live_other"] == 1        # finding-review
    assert diag["project_reserved_workers"] == 1  # flag-hunt 预约
    assert diag["project_hunt_used"] == 3
    assert diag["project_free_slots"] == 0
    # 只读诊断不得改全局上限。
    assert settings.pi_per_project == limit_before


# ---------------------------------------------------------------------------
# 旧 worker 回收
# ---------------------------------------------------------------------------


class _PoolPi:
    """只用于回收断言的极简会话。"""

    def __init__(self, role: str) -> None:
        self.role = role
        self.closed = False

    def alive(self) -> bool:
        return not self.closed

    async def close(self) -> None:  # noqa: D401 - 测试替身
        self.closed = True


def _reclaim_agent(pool: dict[str, _PoolPi], queued: list[dict]) -> ProjectAgent:
    agent = object.__new__(ProjectAgent)
    agent.project_id = "p-reap"
    agent.ctx = SimpleNamespace(
        delegated_tasks=list(queued), run_id="run-reap", project={},
    )
    agent._pi_pool = dict(pool)
    agent._sessions = list(pool.values())
    agent._prompt_locks = {}
    return agent


@pytest.fixture()
def quiet_emit(monkeypatch: pytest.MonkeyPatch) -> list:
    rows: list = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        rows.append((kind, dict(payload or {})))

    monkeypatch.setattr(session_mod, "emit", fake_emit)
    return rows


def test_reclaim_closes_only_stale_workers(
    quiet_emit: list, monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = {
        "lead": _PoolPi("lead"),
        "recon": _PoolPi("recon"),              # scheduled：保留
        "research": _PoolPi("research"),        # 研究院：不是猎面 worker，保留
        "reverse": _PoolPi("reverse"),          # 本回合正在跑：有 prompt lock，保留
        "flag-hunt": _PoolPi("flag-hunt"),      # queued：保留
        "finding-review": _PoolPi("finding-review"),  # review：保留
        "web-exploit": _PoolPi("web-exploit"),  # 旧 worker：回收
        "rce-hunt": _PoolPi("rce-hunt"),        # 旧 worker：回收
    }
    agent = _reclaim_agent(pool, queued=[{"role": "flag-hunt", "task": "继续打入口"}])
    monkeypatch.setattr(
        pi_rt, "spawn_slot_diagnostics",
        lambda _p: {"per_project_limit": 3, "project_hunt_used": 3},
    )

    async def scenario() -> int:
        agent._prompt_locks["reverse"] = asyncio.Lock()
        async with agent._prompt_locks["reverse"]:
            return await agent._reclaim_stale_worker_slots({"lead", "recon"})

    reaped = asyncio.run(scenario())

    assert reaped == 2
    assert pool["lead"].closed is False
    assert pool["recon"].closed is False
    assert pool["research"].closed is False        # 研究院会话绝不能被误关
    assert pool["reverse"].closed is False         # 正在执行的 prompt 不能关
    assert pool["flag-hunt"].closed is False       # queued 角色绝不能被关
    assert pool["finding-review"].closed is False  # 复核会话绝不能被关
    assert pool["web-exploit"].closed is True
    assert pool["rce-hunt"].closed is True
    assert set(agent._pi_pool) == {
        "lead", "recon", "research", "reverse", "flag-hunt", "finding-review",
    }
    assert any("回收旧 worker" in str(p.get("message", "")) for kind, p in quiet_emit if kind == "log")


def test_reclaim_skips_when_slots_are_loose(
    quiet_emit: list, monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool = {"lead": _PoolPi("lead"), "web-exploit": _PoolPi("web-exploit")}
    agent = _reclaim_agent(pool, queued=[])
    monkeypatch.setattr(
        pi_rt, "spawn_slot_diagnostics",
        lambda _p: {"per_project_limit": 4, "project_hunt_used": 1},
    )

    reaped = asyncio.run(agent._reclaim_stale_worker_slots(["lead"]))

    assert reaped == 0
    assert pool["web-exploit"].closed is False
    assert set(agent._pi_pool) == {"lead", "web-exploit"}
    assert not [1 for kind, _p in quiet_emit if kind == "log"]


# ---------------------------------------------------------------------------
# gate timeout 快速收口
# ---------------------------------------------------------------------------


class _FakePi:
    def __init__(self, owner: "_Harness", role: str) -> None:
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
        self.prompts: list[str] = []
        self._successor_brief = ""
        self._ctf_cancel_requested = False
        self._thinking_active = False
        self._outbound_inflight = 0
        self.usage_seen = False
        self.last_context_tokens = 0
        self.cumulative_tokens = 0
        self.idle_turns = 0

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
        assert not self.in_prompt, f"concurrent prompt on {self.role}"
        self.in_prompt = True
        self.prompts.append(instruction)
        self.prompt_rounds += 1
        self.last_prompt_at = time.monotonic()
        self._last_activity_mono = self.last_prompt_at
        try:
            return await self.owner.dispatch(self.role, instruction, self)
        finally:
            self.in_prompt = False


class _Harness:
    def __init__(self, dispatch, roles=("recon",)) -> None:
        self.dispatch = dispatch
        self.roles = list(roles)
        self.sessions: dict[str, _FakePi] = {}
        self.agent = self._make_agent()

    def _make_agent(self) -> ProjectAgent:
        agent = object.__new__(ProjectAgent)
        agent.project_id = "p-gate"
        agent.project = {"config": {}}
        agent.workspace_dir = "/tmp/p-gate-spawn"
        agent.objective = "flag"
        agent.binary_mode = False
        agent.benchmark_mode = True
        agent.brief = ""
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
        agent._force_turn_close = False
        agent._force_turn_close_reason = ""
        agent._chain_brief = ""
        agent._host_triage_brief = ""
        agent._focus_graph_lines = []
        agent._owned_mcp = False
        agent.ctx = SimpleNamespace(
            project={"config": {}},
            objective="flag",
            run_id="run-gate",
            task_subagents=[],
            delegated_tasks=[],
            fanout_roles=list(self.roles),
            goal_reached=False,
            cmd_inflight=0,
            http_inflight=0,
            outbound_inflight=0,
            mark_activity=lambda: None,
        )
        agent._lead_system = lambda: "lead system"
        agent._role_system = lambda role: f"{role} system"
        agent._kick_review = lambda: None
        agent._ensure_review_loop = lambda: None

        async def refresh():
            return None

        async def prepare(_graph):
            return None

        async def begin_fresh(*, connect=True):
            agent._connected = bool(connect)

        async def reap(*, used_roles=None):
            del used_roles

        async def acquire(role, _system_prompt):
            sess = agent._pi_pool.get(role)
            if sess is None:
                sess = _FakePi(self, role)
                self.sessions[role] = sess
                agent._pi_pool[role] = sess
                agent._sessions.append(sess)
            return sess

        agent._refresh_focus_graph = refresh
        agent._prepare_research = prepare
        agent.begin_fresh_session = begin_fresh
        agent._reap_idle_workers = reap
        agent._acquire_pi = acquire
        return agent


def _delegate_tool(agent: ProjectAgent):
    return {
        item._ctfagent_name: item
        for item in tools_mod.build_ctfagent_tools(agent.ctx)
    }["delegate"]


def _events(monkeypatch: pytest.MonkeyPatch) -> list:
    rows: list = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        rows.append((kind, dict(payload or {})))

    monkeypatch.setattr(session_mod, "emit", fake_emit)
    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    return rows


def test_gate_timeout_breaks_turn_fast_without_failing_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = _events(monkeypatch)

    async def scenario():
        async def dispatch(role, instruction, sess):
            del instruction, sess
            if role == "lead":
                await _delegate_tool(agent)({
                    "role": "flag-hunt",
                    "task": "已有立足点，交给热 worker 继续拿旗",
                })
                # 给 drain 足够时间派工，再结束从者。
                await asyncio.sleep(0.02)
                return "lead-result"
            return "worker-result"

        harness = _Harness(dispatch)
        agent = harness.agent
        acquired: list[str] = []

        async def acquire(role, _system_prompt):
            if role == "flag-hunt":
                acquired.append(role)
                raise SpawnSlotTimeout(
                    "Pi 进程闸等待超时（全局 32 / 项目 3），放弃拉起 flag-hunt"
                )
            return await harness._orig_acquire(role, _system_prompt)

        harness._orig_acquire = agent._acquire_pi
        agent._acquire_pi = acquire

        t0 = time.monotonic()
        result = await asyncio.wait_for(agent.run_turn("do work"), timeout=1.5)
        elapsed = time.monotonic() - t0

        assert acquired == ["flag-hunt"]
        # 快速 break：不能等 idle/8 分钟宽限。
        assert elapsed < 0.8, f"turn took {elapsed:.2f}s"
        assert "lead-result" in result["text"]
        assert any(
            "快速收口" in str(p.get("message", ""))
            for kind, p in events if kind == "log"
        )
        # 已消费：本回合收口信号不能泄漏到下一回合。
        assert agent._force_turn_close is False
        assert agent.ctx._force_turn_close is False
        assert all(task.done() for task in agent._hunt_tasks)
        assert agent.ctx.delegated_tasks == []

    asyncio.run(scenario())


def test_force_close_keeps_lead_result_even_when_lead_is_still_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R1：抢槽超时时 lead 仍在跑，收口不能把它的结果一起取消掉。

    审计复现：期望 result 保留 lead 的总结，实际只剩 worker 输出，lead 被取消。
    这里让 lead 一直阻塞到「快速收口」日志出现后才返回，
    以此确定性地命中 force-close 与 lead 仍在运行的重叠窗口。
    """
    events = _events(monkeypatch)
    monkeypatch.setattr(session_mod.settings, "force_close_lead_grace_sec", 2.0)

    async def scenario():
        lead_release = asyncio.Event()

        async def dispatch(role, instruction, sess):
            del instruction, sess
            if role == "lead":
                # lead 还没产出结论就被要求收口。
                await _delegate_tool(agent)({
                    "role": "flag-hunt",
                    "task": "已有立足点，交给热 worker 继续拿旗",
                })
                await lead_release.wait()
                return "lead-result"
            return "worker-result"

        harness = _Harness(dispatch)
        agent = harness.agent

        async def acquire(role, _system_prompt):
            if role == "flag-hunt":
                raise SpawnSlotTimeout(
                    "Pi 进程闸等待超时（全局 32 / 项目 3），放弃拉起 flag-hunt"
                )
            return await harness._orig_acquire(role, _system_prompt)

        harness._orig_acquire = agent._acquire_pi
        agent._acquire_pi = acquire

        async def release_when_force_close_logged():
            # 收口开始后才放 lead 返回：模拟 lead 正在产出结论的那一瞬间。
            for _ in range(200):
                if any(
                    "快速收口" in str(p.get("message", ""))
                    for kind, p in events if kind == "log"
                ):
                    lead_release.set()
                    return
                await asyncio.sleep(0.02)
            lead_release.set()

        asyncio.create_task(release_when_force_close_logged())
        result = await asyncio.wait_for(agent.run_turn("do work"), timeout=8.0)

        assert "lead-result" in result["text"], result["text"]
        assert all(task.done() for task in agent._hunt_tasks)

    asyncio.run(scenario())


def test_no_gate_failure_does_not_force_close(monkeypatch: pytest.MonkeyPatch) -> None:
    events = _events(monkeypatch)

    async def scenario():
        async def dispatch(role, instruction, sess):
            del instruction
            if role == "lead":
                await _delegate_tool(agent)({
                    "role": "flag-hunt",
                    "task": "正常派工，不应触发收口",
                })
                await asyncio.sleep(0.02)
                return "lead-result"
            sess.tool_uses += 1
            return "delegated-ok"

        harness = _Harness(dispatch)
        agent = harness.agent
        result = await asyncio.wait_for(agent.run_turn("do work"), timeout=1.5)

        assert "lead-result" in result["text"]
        assert "delegated-ok" in result["text"]
        assert agent._force_turn_close is False
        assert not any(
            "快速收口" in str(p.get("message", ""))
            for kind, p in events if kind == "log"
        )
        assert agent.ctx.delegated_tasks == []
        assert all(task.done() for task in agent._hunt_tasks)

    asyncio.run(scenario())
