"""payload_probe 必须和 http_request / sensitive_api_probe 走同一套既有闸门（2026-12-24）。

它原来是唯一绕过 `halt_if_full_score` 与 `gate_intent` 的有动作工具 ——
本地核对过另外两个工具的入口都带着这两句，只有它没有。
"""
from __future__ import annotations

import asyncio
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(tmp_path):
    scope = Scope(targets=["target.test"], mode="strict")
    return AgentContext(
        project_id="p_pp_" + tmp_path.name,
        workspace_dir=str(tmp_path / "ws"), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope), objective="flag",
        project={"target": "target.test", "config": {}},
    )


def _payload_probe(ctx):
    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}["payload_probe"]


def _text(out):
    return "\n".join(c.get("text", "") for c in out.get("content", []))


def test_full_score_halts_payload_probe_before_any_request(tmp_path):
    ctx = _ctx(tmp_path)
    fired = []

    async def fake_http(url, method="GET", **_kw):
        fired.append(url)
        return {"status": 200, "body": "ok"}

    ctx.http = fake_http
    ctx.goal_reached = True
    out = asyncio.run(_payload_probe(ctx)({"url": "http://target.test/x", "payloads": ["'"]}))
    assert T.FULL_SCORE_HALT in _text(out)
    assert fired == [], "满分后不许再发请求"


def test_intent_gate_blocks_payload_probe(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    fired = []

    async def fake_http(url, method="GET", **_kw):
        fired.append(url)
        return {"status": 200, "body": "ok"}

    ctx.http = fake_http

    import backend.ctfagent.engine.intent_gate as ig

    async def fake_gate(_ctx):
        return "本条意图已暂停：先按纠偏指令改做法。"

    monkeypatch.setattr(ig, "gate_intent", fake_gate)
    out = asyncio.run(_payload_probe(ctx)({"url": "http://target.test/x", "payloads": ["'"]}))
    assert "已暂停" in _text(out)
    assert fired == []


def test_wiring_anchor_matches_the_other_action_tools():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("async def payload_probe(args: dict) -> dict:")
    head = src[i:i + 900]
    assert "halt_if_full_score(ctx)" in head
    assert "gate_intent(ctx)" in head
    # 另外两个有动作工具的入口也必须仍然带着这两句（防止有人只改一边）
    for name in ("async def http_request(args: dict) -> dict:",
                 "async def sensitive_api_probe(args: dict) -> dict:"):
        j = src.index(name)
        block = src[j:j + 600]
        assert "halt_if_full_score(ctx)" in block and "gate_intent(ctx)" in block
