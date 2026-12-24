"""P92：多阶段 scout/sweep 的安全自动接线。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from backend.ctfagent.agents import tools as T
from backend.ctfagent.agents.context import AgentContext
from backend.ctfagent.exec.guard import Guard
from backend.ctfagent.scope import Scope


class _FakeSession:
    def __init__(self, name, command, cwd=None):
        self.name = name
        self.command = command
        self.cwd = cwd
        self.closed = False

    async def start(self):
        return None

    async def close(self):
        self.closed = True

    def read(self, **_kwargs):
        return "", 0

    def status(self):
        return {
            "name": self.name,
            "command": self.command,
            "exited": False,
            "exit_code": None,
            "buffered": 0,
            "consumed": 0,
            "error": "",
        }


def _ctx(tmp_path):
    scope = Scope(targets=[], mode="strict")
    return AgentContext(
        project_id="p92-sweep",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope, "", objective="flag"),
        objective="flag",
        project={"config": {}},
        run_id="run-p92",
    )


def test_ssh_auto_sweeps_once_but_gdb_does_not(tmp_path, monkeypatch):
    from backend.ctfagent import sweep as sweep_mod
    from backend.ctfagent.engine import intent_gate as gate_mod

    ctx = _ctx(tmp_path)
    monkeypatch.setattr(T, "_interactive_mod", lambda: SimpleNamespace(InteractiveSession=_FakeSession))

    async def noop(*_args, **_kwargs):
        return None

    monkeypatch.setattr(T, "emit", noop)
    monkeypatch.setattr(gate_mod, "gate_intent", noop)
    monkeypatch.setattr(gate_mod, "maybe_confirm_command", noop)
    calls = []

    async def fake_sweep(sess, **_kwargs):
        calls.append(sess.command)
        return [{"title": "身份和系统", "kind": "behavior", "output": "uid=0", "rc": 0}]

    monkeypatch.setattr(sweep_mod, "run_through", fake_sweep)
    tools = {tool._ctfagent_name: tool for tool in T.build_ctfagent_tools(ctx)}

    started = asyncio.run(tools["interactive_session"]({
        "action": "start",
        "name": "ssh1",
        "command": "sshpass -p example ssh admin@target",
        "wait_ms": 1,
    }))
    text = started["content"][0]["text"]
    assert "立足点只读侦察" in text
    assert calls == ["sshpass -p example ssh admin@target"]

    # 手动再次调用只读缓存，不重复执行 9 条命令。
    again = asyncio.run(tools["sweep_host"]({"name": "ssh1"}))
    assert "立足点只读侦察" in again["content"][0]["text"]
    assert len(calls) == 1

    asyncio.run(tools["interactive_session"]({
        "action": "start",
        "name": "gdb1",
        "command": "gdb ./chall",
        "wait_ms": 1,
    }))
    assert len(calls) == 1, "GDB 会话绝不能收到 shell sweep 命令"


def test_entry_probe_invokes_scoped_redis_scout(monkeypatch):
    from backend.ctfagent import entry_probe as probe_mod
    from backend.ctfagent import scout as scout_mod
    from backend.ctfagent.config import settings
    from backend.ctfagent.engine import loop as loop_mod

    async def fake_entry(*_args, **_kwargs):
        return "入口探测结果"

    calls = []

    async def fake_redis(project, **kwargs):
        calls.append((project["id"], kwargs))
        return []

    async def fake_ssh(*_args, **_kwargs):
        raise AssertionError("本测试关闭 SSH scout")

    monkeypatch.setattr(probe_mod, "signature", lambda _project: "signed-entry")
    monkeypatch.setattr(probe_mod, "probe_and_record", fake_entry)
    monkeypatch.setattr(scout_mod, "redis_probe_and_record", fake_redis)
    monkeypatch.setattr(scout_mod, "probe_and_record", fake_ssh)
    monkeypatch.setattr(settings, "scout_ssh_quick", False, raising=False)
    monkeypatch.setattr(settings, "scout_redis_quick", True, raising=False)
    monkeypatch.setattr(settings, "scout_redis_ports", "6379", raising=False)
    monkeypatch.setattr(settings, "scout_redis_budget_sec", 20, raising=False)

    project = {"id": "p92-redis", "target": "10.0.0.8:6379", "config": {}}
    text = asyncio.run(loop_mod._entry_probe_note(project, "p92-redis", "run1", 1, 0))
    assert text == "入口探测结果"
    assert calls == [("p92-redis", {"redis_ports": [6379], "budget_sec": 20.0})]
