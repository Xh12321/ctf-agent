"""短 Explore、token 轮换和 plain 模式的真实 async 行为回归。"""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from . import mcp_http, session
from .pi_runtime import PiSession
from .session import ProjectAgent


class _FakePi:
    created: list["_FakePi"] = []
    delays: dict[str, float] = {}

    def __init__(self, **kwargs):
        self.role = kwargs["role"]
        self.provider = kwargs.get("provider", "fake")
        self.model = kwargs.get("model", "fake")
        self.run_id = kwargs.get("run_id")
        self.on_activity = kwargs.get("on_activity")
        self.prompt_rounds = 0
        self.total_tokens = 0
        self.last_context_tokens = 0
        self.usage_seen = False
        self.tool_uses = 0
        self.closed = False
        self.texts: list[str] = []
        self.instructions: list[str] = []
        self.proc = None
        self.__class__.created.append(self)

    def alive(self):
        return not self.closed

    async def start(self):
        return None

    async def close(self):
        self.closed = True

    async def abort(self):
        return None

    async def prompt(self, instruction, timeout=0):
        del timeout
        self.prompt_rounds += 1
        self.instructions.append(instruction)
        self.texts = []
        delay = self.delays.get(self.role, 0)
        if delay:
            self.texts = ["partial-explore"]
            await asyncio.sleep(delay)
        return f"{self.role}-done"


class ExploreMemoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.events: list[tuple[str, dict]] = []
        _FakePi.created.clear()
        _FakePi.delays.clear()

        async def fake_emit(_pid, kind, payload, run_id=None):
            del run_id
            self.events.append((kind, dict(payload)))

        for patcher in (
            patch.object(session, "PiSession", _FakePi),
            patch.object(session, "emit", fake_emit),
            patch.object(session, "resolve_pi_route", return_value=("fake", "fake")),
            patch.object(session, "skill_abs_paths", return_value=[]),
            patch("ctfagent.graph.store.findings_pending_secondary", new=AsyncMock(return_value=[])),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _agent(self, pid="p-explore-memory") -> ProjectAgent:
        agent = object.__new__(ProjectAgent)
        agent.project_id = pid
        agent.workspace_dir = self.tmp.name
        agent.project = {"id": pid, "config": {"objective": "flag"}}
        agent.objective = "flag"
        agent.brief = ""
        agent.scope = SimpleNamespace(targets=[])
        agent.binary_mode = False
        agent.benchmark_mode = True
        agent.model = "fake"
        agent._pass_provider = None
        agent._pass_model = None
        agent._role_provider_cur = ""
        agent._project_skill_names = []
        agent._roles = {r: {"prompt": r} for r in ("recon", "web-exploit", "research")}
        agent._worker_templates = {}
        agent._sessions = []
        agent._pi_pool = {}
        agent._pi_locks = {}
        agent._prompt_locks = {}
        agent._hunt_tasks = set()
        agent._connected = False
        agent.last_session_id = None
        agent._research_last_signature = ""
        agent._research_last_run_at = 0.0
        agent._research_run_count = 0
        agent._research_calls = 0
        agent._research_turn_calls = 0
        agent._research_turn_started = False
        agent._turn_graph = {"nodes": [], "edges": [], "intents": []}
        agent.ctx = SimpleNamespace(
            project=agent.project, run_id="run-explore", fanout_roles=["web-exploit"],
            task_subagents=[], delegated_tasks=[], goal_reached=False, cmd_inflight=0,
            flags_correct=1, flags_needed=2, mark_activity=lambda: None,
        )
        agent._focused_instruction = lambda _role, text: text
        agent._lead_system = lambda: "lead"
        agent._role_system = lambda role: role
        agent._ensure_review_loop = lambda: None
        agent._kick_review = lambda: None
        agent._reap_idle_workers = AsyncMock()
        return agent

    async def test_explore_budget_is_shared_by_mcp_and_rest_but_not_graph(self):
        pid = "p-explore-budget"
        calls = []

        async def handler(args):
            calls.append(dict(args))
            return {"content": [{"type": "text", "text": "ok"}]}

        mcp_http._TOOLS[pid] = {"run_cmd": handler, "add_node": handler}
        self.addCleanup(mcp_http._TOOLS.pop, pid, None)
        self.addCleanup(mcp_http._EXPLORE_CALLS.pop, (pid, "recon"), None)

        async def mcp(name):
            return await mcp_http._dispatch(pid, {
                "jsonrpc": "2.0", "id": len(calls) + 1, "method": "tools/call",
                "params": {"name": name, "arguments": {"value": "x"}},
            }, role="recon")

        with (
            patch.object(session.settings, "explore_roles", "recon"),
            patch.object(session.settings, "explore_max_tool_calls", 2),
        ):
            mcp_http.reset_explore_budget(pid, "recon")
            self.assertFalse((await mcp("run_cmd"))["result"]["isError"])
            for _ in range(4):
                self.assertFalse((await mcp("add_node"))["result"]["isError"])
            self.assertFalse((await mcp("run_cmd"))["result"]["isError"])
            denied = await mcp("run_cmd")
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("立即结束", str(denied))
            self.assertEqual(len(calls), 6)

            class Request:
                headers = {"x-ctfagent-role": "recon"}
                async def json(self):
                    return {"value": "rest"}

            # REST 与 MCP 共用同一计数：不 reset，第一次 REST 动作就必须被拒绝。
            with (
                patch.object(mcp_http, "ensure_project_tools", new=AsyncMock(return_value=True)),
                patch("ctfagent.engine.scheduler.manager.is_running", return_value=True),
            ):
                out = await mcp_http.call_agent_tool(pid, "run_cmd", Request())
            self.assertTrue(out["is_error"])
            self.assertEqual(len(calls), 6)

    async def test_explore_timeout_returns_partial_and_closes_only_recon(self):
        agent = self._agent("p-explore-timeout")
        with (
            patch.object(session.settings, "explore_roles", "recon"),
            patch.object(session.settings, "explore_max_seconds", 0.02),
            patch.object(session.settings, "session_token_budget", 0),
            patch.object(session.settings, "session_max_rounds", 0),
        ):
            await agent._run_one("lead", "lead", "lead task")
            lead = agent._pi_pool["lead"]
            _FakePi.delays["recon"] = 1
            result = await agent._run_one("recon", "recon", "one intent")
        self.assertTrue(result["partial"])
        self.assertEqual(result["error"], "timeout")
        self.assertEqual(result["text"], "partial-explore")
        self.assertNotIn("recon", agent._pi_pool)
        self.assertTrue(lead.alive())
        self.assertIs(agent._pi_pool["lead"], lead)

    async def test_every_explore_task_is_fresh_but_plain_worker_stays_pooled(self):
        agent = self._agent("p-explore-fresh")
        with (
            patch.object(session.settings, "explore_roles", "recon"),
            patch.object(session.settings, "session_token_budget", 0),
            patch.object(session.settings, "session_max_rounds", 0),
        ):
            await agent._run_one("recon", "recon", "intent one")
            first = _FakePi.created[-1]
            await agent._run_one("recon", "recon", "intent two")
            second = _FakePi.created[-1]
            await agent._run_one("web-exploit", "worker", "task one")
            await agent._run_one("web-exploit", "worker", "task two")
        self.assertIsNot(first, second)
        self.assertTrue(first.closed)
        self.assertTrue(second.closed)
        self.assertIn("一个明确任务", second.instructions[0])
        workers = [s for s in _FakePi.created if s.role == "web-exploit"]
        self.assertEqual(len(workers), 1)
        self.assertEqual(workers[0].prompt_rounds, 2)
        self.assertFalse(workers[0].closed)

    async def test_token_rotation_has_layered_handoff_only_on_first_prompt(self):
        agent = self._agent("p-token-rotation")
        root = Path(self.tmp.name)
        sha = "a" * 64
        evidence = root / "evidence" / "aa" / f"{sha}.txt"
        evidence.parent.mkdir(parents=True)
        evidence.write_text("raw proof", encoding="utf-8")
        (root / "FINDINGS.md").write_text("- [CONFIRMED] /download leaks source\n", encoding="utf-8")
        (root / "methods.json").write_text(json.dumps([
            {"title": "verified card", "verified": True, "steps": ["curl http://target/a"]},
            {"title": "unverified card", "verified": False, "steps": ["curl http://target/b"]},
        ]), encoding="utf-8")
        agent._turn_graph = {
            "nodes": [{"key": "service:http", "type": "service", "title": "HTTP"}],
            "edges": [], "intents": [], "stats": {"nodes": 1},
        }
        with (
            patch.object(session.settings, "explore_roles", "recon"),
            patch.object(session.settings, "session_token_budget", 100),
            patch.object(session.settings, "session_max_rounds", 10),
        ):
            await agent._run_one("web-exploit", "worker", "first")
            old = agent._pi_pool["web-exploit"]
            # 轮换预算只看最近上下文水位；累计账单单独记录，不参与触发。
            old.total_tokens = 100
            old.last_context_tokens = 100
            old.usage_seen = True
            await agent._run_one("web-exploit", "worker", "second")
            new = agent._pi_pool["web-exploit"]
            await agent._run_one("web-exploit", "worker", "third")
        self.assertIsNot(old, new)
        self.assertTrue(old.closed)
        self.assertEqual(len(new.instructions), 2)
        handoff = new.instructions[0]
        self.assertIn("L0 EVIDENCE", handoff)
        self.assertIn(sha, handoff)
        self.assertIn("service:http", handoff)
        self.assertIn("/download leaks source", handoff)
        self.assertIn("verified card", handoff)
        self.assertNotIn("unverified card", handoff)
        self.assertNotIn("SUCCESSOR HANDOFF", new.instructions[1])
        rotations = [p for kind, p in self.events if kind == "session_rotation"]
        self.assertEqual(len(rotations), 1)
        self.assertEqual(rotations[0]["reason"], "token_budget")

    async def test_plain_has_only_lead_no_research_or_lead_budget_default_keeps_worker(self):
        plain = self._agent("p-plain")
        with (
            patch.object(session.settings, "plain_agent_mode", True),
            patch.object(session.settings, "lead_tool_budget_per_turn", 1),
        ):
            result = await asyncio.wait_for(plain.run_turn("work"), timeout=1)
            self.assertEqual(mcp_http._lead_budget_block("p-plain", "lead", "run_cmd"), "")
        self.assertEqual(result["task_subagents"], [])
        self.assertEqual(result["research_calls"], 0)
        self.assertEqual([s.role for s in _FakePi.created], ["lead"])
        self.assertIn("普通单 Agent 模式", _FakePi.created[0].instructions[0])

        _FakePi.created.clear()
        normal = self._agent("p-normal")
        with patch.object(session.settings, "plain_agent_mode", False):
            result = await asyncio.wait_for(normal.run_turn("work"), timeout=1)
        self.assertEqual(result["task_subagents"], ["web-exploit"])
        self.assertEqual({s.role for s in _FakePi.created}, {"lead", "web-exploit"})

    async def test_round_budget_remains_fallback_without_usage(self):
        agent = self._agent("p-round-fallback")
        with (
            patch.object(session.settings, "session_token_budget", 250000),
            patch.object(session.settings, "session_max_rounds", 1),
        ):
            await agent._run_one("web-exploit", "worker", "first")
            old = agent._pi_pool["web-exploit"]
            self.assertFalse(old.usage_seen)
            await agent._run_one("web-exploit", "worker", "second")
            new = agent._pi_pool["web-exploit"]
        self.assertIsNot(old, new)
        self.assertTrue(old.closed)
        self.assertIn("SUCCESSOR HANDOFF", new.instructions[0])
        rotation = [p for kind, p in self.events if kind == "session_rotation"]
        self.assertEqual(rotation[-1]["reason"], "round_budget")

    async def test_usage_accumulates_total_tokens(self):
        sess = object.__new__(PiSession)
        sess.role = "web-exploit"
        sess.provider = sess.model = "fake"
        sess.project_id = ""
        sess.run_id = None
        sess._emit = None
        sess.total_tokens = 0
        sess.usage_seen = False
        for total in (70, 50):
            await sess._note_usage({"role": "assistant", "usage": {"totalTokens": total}}, "message_end")
        await sess._note_usage({"role": "assistant", "usage": {"totalTokens": 900}}, "turn_end")
        self.assertEqual(sess.total_tokens, 120)
        self.assertTrue(sess.usage_seen)


if __name__ == "__main__":
    unittest.main()
