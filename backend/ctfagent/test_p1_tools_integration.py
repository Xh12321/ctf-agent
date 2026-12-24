"""P1 tools.py 集成：原始输出证据与跨题情报来源。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import tools as tools_mod  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.exec.runner import CmdResult  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "p1-tools-integration"


def _ctx(tmp_path):
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id=PID,
        workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {"id": PID, "config": {}}
    ctx.objective = "flag"
    ctx.run_id = "run-p1-tools"
    return ctx


def _tools(ctx):
    return {
        item._ctfagent_name: item
        for item in tools_mod.build_ctfagent_tools(ctx)
    }


def test_run_cmd_exposes_output_limit_and_raw_paths(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    raw_out = tmp_path / "full.stdout"
    raw_err = tmp_path / "full.stderr"
    raw_out.write_text("complete stdout", encoding="utf-8")
    raw_err.write_text("complete stderr", encoding="utf-8")
    rows = []

    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        rows.append((kind, dict(payload or {})))

    async def fake_run(command, timeout=0):
        del command, timeout
        return CmdResult(
            exit_code=0,
            stdout="preview stdout",
            stderr="preview stderr",
            duration=0.1,
            failure_class="ok",
            raw_stdout_path=str(raw_out),
            raw_stderr_path=str(raw_err),
            output_limit={"message": "stdout reached the memory limit"},
        )

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    monkeypatch.setattr(ctx, "run_command", fake_run)
    result = asyncio.run(_tools(ctx)["run_cmd"]({"command": "python3 render-output.py"}))
    body = result["content"][0]["text"]
    assert "stdout reached the memory limit" in body
    assert str(raw_out) in body and str(raw_err) in body
    assert "read_file" in body and "不得把预览当作完整输出" in body
    payload = next(payload for kind, payload in rows if kind == "tool_result")
    assert payload["raw_stdout_path"] == str(raw_out)
    assert payload["raw_stderr_path"] == str(raw_err)
    assert payload["output_limit"]["message"] == "stdout reached the memory limit"


def test_run_cmd_normal_output_has_no_limit_suffix(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)

    async def fake_emit(*_args, **_kwargs):
        return None

    async def fake_run(command, timeout=0):
        del command, timeout
        return CmdResult(exit_code=0, stdout="ordinary", stderr="", failure_class="ok")

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    monkeypatch.setattr(ctx, "run_command", fake_run)
    result = asyncio.run(_tools(ctx)["run_cmd"]({"command": "python3 ordinary-output.py"}))
    body = result["content"][0]["text"]
    assert "【输出限制】" not in body
    assert "【完整原始输出】" not in body


def test_intel_broadcast_uses_project_source_but_local_keeps_role(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    calls = {}

    def fake_local(_workspace, _claim, _evidence, **kwargs):
        calls["local"] = kwargs
        return {"ok": True, "total": 1}

    def fake_global(_claim, _evidence, **kwargs):
        calls["global"] = kwargs
        return {"ok": True, "total": 1}

    monkeypatch.setattr("backend.ctfagent.blackboard.add_intel", fake_local)
    monkeypatch.setattr("backend.ctfagent.blackboard.add_global_intel", fake_global)
    monkeypatch.setattr("backend.ctfagent.blackboard.infer_cluster", lambda _ws: "same-family")
    monkeypatch.setattr(tools_mod, "_caller_role", lambda: "recon")
    result = asyncio.run(_tools(ctx)["intel_share"]({
        "claim": "同族入口存在相同备份下载行为",
        "evidence": "GET /backup 返回 200 且包含可复核文件头",
        "confidence": "verified",
        "broadcast": True,
    }))
    assert not result.get("is_error")
    assert calls["local"]["source"] == "recon"
    assert calls["global"]["source"] == PID
    assert calls["global"]["cluster"] == "same-family"
