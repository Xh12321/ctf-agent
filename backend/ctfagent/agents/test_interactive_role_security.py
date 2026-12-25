"""交互式 Guard、delegate 角色边界与分角色 Schema 注册回归。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import interactive as I  # noqa: E402
from backend.ctfagent.agents import mcp_http as M  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.engine.intent_gate import tool_caller_role  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(tmp_path) -> AgentContext:
    scope = Scope(targets=["10.0.0.1"], mode="strict")
    ctx = AgentContext(
        project_id="p-interactive-role-security",
        workspace_dir=str(tmp_path), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope, objective="flag"), objective="flag",
    )
    ctx.project = {"target": "10.0.0.1", "config": {}}
    return ctx


def _tools(ctx) -> dict:
    return {item._ctfagent_name: item for item in T.build_ctfagent_tools(ctx)}


def _text(result: dict) -> str:
    return result["content"][0]["text"]


@pytest.fixture(autouse=True)
def _no_emit(monkeypatch):
    async def no_emit(*_args, **_kwargs):
        return None
    monkeypatch.setattr(T, "emit", no_emit)


def test_interactive_start_uses_real_guard_and_p67_before_spawn(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    created = []

    class ForbiddenSession:
        def __init__(self, *args, **kwargs):
            created.append((args, kwargs))
            raise AssertionError("被 Guard 拒绝的命令不得创建会话")

    monkeypatch.setattr(I, "InteractiveSession", ForbiddenSession)
    handler = _tools(ctx)["interactive_session"]
    for command, marker in (
        ("cat /proc/self/environ", "禁止读取 agent"),
        ("nc 10.0.0.2 80", "拦截"),
    ):
        result = asyncio.run(handler({
            "action": "start", "command": command, "wait_ms": 0,
        }))
        assert result.get("is_error") is True
        assert marker in _text(result)
    assert created == []
    assert I.registry_for(ctx).sessions == {}


def test_interactive_send_cannot_bypass_guard_or_sensitive_file_rule(tmp_path):
    ctx = _ctx(tmp_path)

    class FakeSession:
        def __init__(self):
            self.sent = []

        async def send(self, data, *, newline=True):
            self.sent.append((data, newline))

    fake = FakeSession()
    I.registry_for(ctx).sessions["s1"] = fake
    handler = _tools(ctx)["interactive_session"]
    for data in ("cat /proc/1/environ", "nc 10.0.0.2 80"):
        result = asyncio.run(handler({
            "action": "send", "name": "s1", "data": data, "wait_ms": 0,
        }))
        assert result.get("is_error") is True
    assert fake.sent == []


def test_send_and_read_reject_unbounded_wait_without_side_effect(tmp_path):
    ctx = _ctx(tmp_path)

    class FakeSession:
        sent = []
        read_calls = 0

        async def send(self, data, *, newline=True):
            self.sent.append(data)

        def read(self, **_kwargs):
            self.read_calls += 1
            return "", 0

    fake = FakeSession()
    I.registry_for(ctx).sessions["s1"] = fake
    handler = _tools(ctx)["interactive_session"]
    for action in ("send", "read"):
        result = asyncio.run(handler({
            "action": action, "name": "s1", "data": "id", "wait_ms": 5001,
        }))
        assert result.get("is_error") is True
        assert "0..5000" in _text(result)
    assert fake.sent == [] and fake.read_calls == 0
    assert T._interactive_wait_ms({}, 400) == 400
    assert T._interactive_wait_ms({"wait_ms": 0}, 400) == 0
    assert T._interactive_wait_ms({"wait_ms": 5000}, 400) == 5000


@pytest.mark.parametrize("caller", ["research", "recon", "web-exploit", "other", ""])
def test_delegate_backend_rejects_every_non_lead_caller(tmp_path, caller):
    ctx = _ctx(tmp_path)
    delegate = _tools(ctx)["delegate"]
    token = tool_caller_role.set(caller)
    try:
        result = asyncio.run(delegate({
            "role": "recon", "task": "只检查当前授权目标的 robots 文件",
        }))
    finally:
        tool_caller_role.reset(token)
    assert result.get("is_error") is True
    assert "只有 lead" in _text(result)
    assert ctx.delegated_tasks == []


def test_delegate_backend_still_accepts_lead(tmp_path):
    ctx = _ctx(tmp_path)
    token = tool_caller_role.set("lead")
    try:
        result = asyncio.run(_tools(ctx)["delegate"]({
            "role": "web-exploit", "task": "只检查当前授权入口的下载参数",
        }))
    finally:
        tool_caller_role.reset(token)
    assert result.get("is_error") is not True
    assert len(ctx.delegated_tasks) == 1


def _global_registrations() -> dict[str, set[str]]:
    out = {}
    for objective in ("flag", "getshell"):
        ctx = _ctx(Path("/tmp"))
        ctx.objective = objective
        out[objective] = {
            item._ctfagent_name for item in T.build_ctfagent_tools(ctx)
        }
    return out


def test_role_schemas_are_registered_subsets_and_global_count_is_pinned():
    global_by_objective = _global_registrations()
    assert len(T.tool_names()) == 36      # 35 → 36：2026-12-24 新增 entry_probe
    assert set(T.tool_names()) == set.union(*global_by_objective.values())

    for role in ("lead", "recon", "web-exploit", "reverse", "protocol-model", "research", "other"):
        for objective, global_names in global_by_objective.items():
            ctx = _ctx(Path("/tmp"))
            ctx.objective = objective
            built = {item._ctfagent_name for item in T.build_ctfagent_tools(ctx, role=role)}
            mapped = set(T.mcp_tool_map(ctx, role=role))
            defs = {item["name"] for item in T.mcp_tool_defs(ctx, role=role)}
            assert built == mapped == defs
            assert built <= global_names | ({"search_intent_log"} if role == "research" else set())
            if role not in ("", "lead"):
                assert "delegate" not in built
            if role == "lead":
                assert built == global_names
            if role == "research":
                assert built <= T.research_tool_names()


def test_http_schema_and_forged_worker_call_share_role_allowlist(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    pid = ctx.project_id
    global_defs = T.mcp_tool_defs(ctx)
    monkeypatch.setitem(M._DEFS, pid, global_defs)
    monkeypatch.setitem(M._RESEARCH_DEFS, pid, T.mcp_tool_defs(ctx, role="research"))

    async def scenario():
        for role in ("lead", "recon", "web-exploit", "reverse", "protocol-model", "research", "other"):
            defs = await M._merged_defs(pid, role)
            # 用全量源清单计算，不能拿已经过滤的结果自我作证。
            source = T.mcp_tool_defs(ctx, role="research") if role == "research" else global_defs
            expected = set(T.role_tool_names(role, [item["name"] for item in source]))
            assert {item["name"] for item in defs} == expected
            if role != "lead":
                assert "delegate" not in {item["name"] for item in defs}

        called = []

        async def forbidden(_args):
            called.append(True)
            return {"content": [{"type": "text", "text": "must not run"}]}

        monkeypatch.setitem(M._TOOLS, pid, {"delegate": forbidden})
        result = await M._dispatch(pid, {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "delegate", "arguments": {}},
        }, role="recon")
        assert result["result"]["isError"] is True
        assert called == []

    asyncio.run(scenario())
