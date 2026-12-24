"""遍末两阶段收尾：只读、有界、事件、项目隔离清理与重复/信号安全。"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import signal
from types import SimpleNamespace
import sys

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent import oob as O  # noqa: E402
from backend.ctfagent import wrapup as W  # noqa: E402
from backend.ctfagent.agents import mcp_http as bridge  # noqa: E402
from backend.ctfagent.engine import loop as L  # noqa: E402
from backend.ctfagent.exec import runner as R  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _text(out):
    return out["content"][0]["text"]


def test_wrap_tool_gate_is_local_read_only_and_project_scoped(monkeypatch):
    ctx = SimpleNamespace(wrap_read_only=True)
    calls = []

    def fn(name):
        async def call(args):
            calls.append((name, args))
            return {"content": [{"type": "text", "text": "ran"}], "is_error": False}
        return call

    own = {name: fn(name) for name in (
        "http_request", "run_cmd", "read_file", "write_handoff", "oob_session",
        "interactive_session",
    )}
    other = {"http_request": fn("other-http")}
    monkeypatch.setattr(bridge, "_TOOLS", {"p-wrap": own, "p-other": other})
    monkeypatch.setattr(bridge, "_RESEARCH_TOOLS", {})
    L._install_wrap_tool_gate("p-wrap", ctx)

    async def scenario():
        for name, args in (
            ("http_request", {}), ("run_cmd", {"command": "cat chain.json"}),
            ("oob_session", {"action": "start"}),
            ("interactive_session", {"action": "send"}),
        ):
            out = await own[name](args)
            assert out["is_error"] and "wrap_up" in _text(out)
        for name, args in (
            ("read_file", {}), ("write_handoff", {}),
            ("oob_session", {"action": "read"}),
            ("oob_session", {"action": "stop"}),
            ("interactive_session", {"action": "read"}),
        ):
            out = await own[name](args)
            assert not out["is_error"]
        # 已安装的包装幂等；其它项目没有包门，正常阶段也不受影响。
        L._install_wrap_tool_gate("p-wrap", ctx)
        assert not (await other["http_request"]({}))["is_error"]
        ctx.wrap_read_only = False
        assert not (await own["http_request"]({}))["is_error"]

    asyncio.run(scenario())


def test_runner_wrap_gate_rejects_before_spawning(tmp_path, monkeypatch):
    scope = Scope(targets=[])
    guard = Guard(scope)
    guard.wrap_read_only = True

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("wrap attack command must not spawn")

    monkeypatch.setattr(R.asyncio, "create_subprocess_shell", forbidden)

    async def scenario():
        result = await R.run_shell(
            "echo must-not-run", cwd=str(tmp_path), guard=guard, project_id="p-wrap",
        )
        assert result.blocked and result.category == "wrap_read_only"
        assert result.failure_class == "guard" and "未执行" in result.reason

    asyncio.run(scenario())


def test_kill_cmds_only_own_project_and_idempotent(monkeypatch):
    killed = []
    monkeypatch.setattr(R, "_LIVE_CMDS", {101: "p-one", 102: "p-two", 103: "platform"})
    monkeypatch.setattr(R.os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    assert R.kill_cmds_for_project("p-one") == 1
    assert killed == [(101, signal.SIGKILL)]
    assert R.kill_cmds_for_project("p-one") == 0
    assert killed == [(101, signal.SIGKILL)]
    assert R._LIVE_CMDS == {102: "p-two", 103: "platform"}


class _Agent:
    def __init__(self, workspace: Path, *, slow: bool = False):
        self.workspace_dir = str(workspace)
        self.ctx = SimpleNamespace(wrap_read_only=False)
        self.guard = SimpleNamespace(wrap_read_only=False)
        self._hunt_tasks = set()
        self._review_task = None
        self._page_task = None
        self.slow = slow
        self.model_calls = 0
        self.close_calls = 0
        self.model_cancelled = False

    def _lead_system(self):
        return "existing-system"

    async def _run_one(self, role, system, instruction):
        assert role == "lead" and system == "existing-system"
        assert self.ctx.wrap_read_only and self.guard.wrap_read_only
        assert "write_handoff" in instruction
        self.model_calls += 1
        if self.slow:
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                self.model_cancelled = True
                raise
        return {"text": "handoff done"}

    async def close(self):
        self.close_calls += 1
        if self.slow:
            await asyncio.sleep(60)


def _stub_wrap(monkeypatch, events, oob_calls, command_calls):
    async def emit(pid, kind, payload=None, run_id=None, **_kwargs):
        events.append({"pid": pid, "kind": kind, "payload": dict(payload or {}), "run_id": run_id})

    async def graph(_pid):
        return {"nodes": [], "edges": [], "findings": []}

    async def collect(_pid, _rid):
        return {}

    async def cleanup(pid, *, reason=""):
        oob_calls.append((pid, reason))
        return {"sessions": 1, "cleaned": 1, "background_tasks": 2, "errors": 0}

    def kill_cmds(pid):
        command_calls.append(pid)
        return 1

    monkeypatch.setattr(L, "emit", emit)
    monkeypatch.setattr(L.gstore, "get_graph", graph)
    from backend.ctfagent import handoff as H
    monkeypatch.setattr(H, "collect", collect)
    monkeypatch.setattr(O, "cleanup_project_sessions", cleanup)
    monkeypatch.setattr(R, "kill_cmds_for_project", kill_cmds)
    from backend.ctfagent.agents import pi_runtime as P
    monkeypatch.setattr(P, "kill_live_for_project", lambda _pid: 0)


def test_wrap_deadline_event_artifacts_and_repeat_are_safe(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "WRAP_SECONDS", 0.08)
    events, oob_calls, command_calls = [], [], []
    _stub_wrap(monkeypatch, events, oob_calls, command_calls)
    agent = _Agent(tmp_path, slow=True)
    saved = []

    async def save_hunt():
        saved.append(agent.ctx._wrap_state["pass_n"])

    async def scenario():
        started = asyncio.get_running_loop().time()
        result = await L._wrap_up_and_cleanup(
            agent,
            {"config": {"benchmark": {"instance_epoch": "epoch-7"}}},
            "p-wrap", "run-wrap", reason="runtime_cap", pass_n=2,
            summary="existing summary", save_hunt=save_hunt,
        )
        elapsed = asyncio.get_running_loop().time() - started
        assert elapsed < 0.2, result
        assert result["duration_sec"] < 0.2 and result["cleanup_done"]
        assert agent.model_calls == 1 and agent.model_cancelled
        assert (tmp_path / "chain.json").is_file()
        assert (tmp_path / "handoff.md").is_file()
        assert saved == [2]
        again = await L._wrap_up_and_cleanup(
            agent, {}, "p-wrap", "run-wrap", reason="ignored", pass_n=99,
            summary="", save_hunt=save_hunt,
        )
        assert again is result

    asyncio.run(scenario())
    wraps = [event for event in events if event["kind"] == "wrap_up"]
    assert len(wraps) == 1
    payload = wraps[0]["payload"]
    assert payload["reason"] == "runtime_cap" and payload["pass_n"] == 2
    assert payload["instance_epoch"] == "epoch-7" and payload["read_only"] is True
    assert payload["timeout_sec"] == 0.08
    assert payload["ends_at"] - payload["started_at"] == pytest.approx(0.08)
    assert agent.model_calls == 1 and len(saved) == 1
    assert oob_calls == [("p-wrap", "wrap_up")]
    assert command_calls == ["p-wrap", "p-wrap"]


def test_cancellation_waits_for_same_cleanup_path(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "WRAP_SECONDS", 0.2)
    events, oob_calls, command_calls = [], [], []
    _stub_wrap(monkeypatch, events, oob_calls, command_calls)
    agent = _Agent(tmp_path)

    async def scenario():
        async def background():
            await asyncio.sleep(60)

        hunt = asyncio.create_task(background())
        review = asyncio.create_task(background())
        page = asyncio.create_task(background())
        agent._hunt_tasks = {hunt}
        agent._review_task = review
        agent._page_task = page
        interactive_closed = []

        class Registry:
            def __init__(self):
                self.sessions = {"s1": SimpleNamespace(proc=None, _reader=None)}

            async def close_all(self):
                interactive_closed.append(True)
                self.sessions.clear()

        agent.ctx._interactive_registry = Registry()
        task = asyncio.create_task(L._wrap_up_and_cleanup(
            agent, {}, "p-signal", "run-signal", reason="user_stop", pass_n=3,
            summary="stop", allow_model=False,
        ))
        await asyncio.sleep(0)
        task.cancel()
        result = await task
        assert result["cleanup_done"] and not result["model_attempted"]
        assert result["cancelled_tasks"] == 3 and result["interactive_sessions"] == 1
        assert hunt.done() and review.done() and page.done()
        assert interactive_closed == [True]
        assert agent.model_calls == 0

    asyncio.run(scenario())
    wrap = next(event for event in events if event["kind"] == "wrap_up")
    assert wrap["payload"]["reason"] == "user_stop" and wrap["payload"]["pass_n"] == 3


def test_wrap_does_not_add_attack_time_or_fourth_pass():
    import inspect
    final = inspect.getsource(L.run_project_loop).rsplit("    finally:", 1)[1]
    assert final.index("_wrap_up_and_cleanup") < final.index("close_challenge")
    assert L._attack_budget_remaining(31, ctf_clocks=True) == 1
    assert L._attack_budget_remaining(30, ctf_clocks=True) == 0
    assert L._attack_budget_remaining(20, ctf_clocks=True) == 0
    assert L._attack_budget_remaining(20, ctf_clocks=False) == 20
    state = {"hunt": {"pass_n": 3, "pass_elapsed_sec": 3600, "pass_budget_exhausted": True}}
    from backend.ctfagent.project_status import resolve_pass_state
    plan = resolve_pass_state(state)
    assert not plan["allowed"] and plan["hunt"]["pass_n"] == 3


def test_oob_kill_group_still_sigkills_when_cleanup_wait_is_cancelled(monkeypatch):
    calls = []
    monkeypatch.setattr(O.os, "killpg", lambda pgid, sig: calls.append((pgid, sig)))

    class Proc:
        returncode = None

        async def wait(self):
            await asyncio.sleep(60)

    session = SimpleNamespace(cleanup_done=False, process_group_id=4321, proc=Proc())

    async def scenario():
        task = asyncio.create_task(O._kill_group(session))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await O._kill_group(session)  # 已完成清理时不重复发信号。

    asyncio.run(scenario())
    assert calls == [(4321, signal.SIGTERM), (4321, signal.SIGKILL)]


def _oob_ctx(tmp_path: Path, pid: str):
    return SimpleNamespace(
        project_id=pid, workspace_dir=str(tmp_path / pid), project={"config": {}},
        own_addrs=set(), guard=SimpleNamespace(self_hosts=set()), wrap_read_only=False,
    )


def test_oob_project_cleanup_all_sessions_repeat_and_wrap_start_rejected(tmp_path):
    one = _oob_ctx(tmp_path, "p-oob-one")
    two = _oob_ctx(tmp_path, "p-oob-two")

    async def scenario():
        first = await O.start_session(one, name="one", timeout=5)
        second = await O.start_session(two, name="two", timeout=5)
        first_pgid = first["process_group_id"]
        second_pgid = second["process_group_id"]
        try:
            cleaned = await O.cleanup_project_sessions(one.project_id)
            assert cleaned["sessions"] == 1 and cleaned["cleaned"] == 1
            with pytest.raises(ProcessLookupError):
                os.killpg(first_pgid, 0)
            # 另一项目的监听器和后台任务不被触碰。
            os.killpg(second_pgid, 0)
            other = O._lookup(two, name="two")
            assert not other.cleanup_done and other.status == "listening"
            repeated = await O.cleanup_project_sessions(one.project_id)
            assert repeated["cleaned"] == 0
            two.wrap_read_only = True
            denied = await O.handle(two, {"action": "start", "name": "forbidden"})
            assert denied["code"] == "wrap_read_only" and not denied["ok"]
        finally:
            await O.cleanup_project_sessions(one.project_id)
            await O.cleanup_project_sessions(two.project_id)
        with pytest.raises(ProcessLookupError):
            os.killpg(second_pgid, 0)

    asyncio.run(scenario())
