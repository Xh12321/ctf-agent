"""研究院运行时、工具权限与提示词稳定性回归（不访问真实目标/模型）。"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from .. import methods as method_store
from ..engine.loop import _set_research_context
from ..engine.turn_close import role_wrote_turn_done
from . import mcp_http, research, session, tools as agent_tools
from .session import ProjectAgent


class ResearchRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.events: list[tuple[str, dict]] = []

        async def fake_emit(_pid, kind, payload, run_id=None):
            del run_id
            self.events.append((kind, dict(payload)))

        for patcher in (
            patch.object(session, "emit", new=fake_emit),
            patch(
                "ctfagent.graph.store.findings_pending_secondary",
                new=AsyncMock(return_value=[]),
            ),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _agent(self, graph: dict, *, fanout: list[str] | None = None) -> ProjectAgent:
        agent = object.__new__(ProjectAgent)
        agent.project_id = "p-research-runtime"
        agent.workspace_dir = self._tmp.name
        agent.project = {
            "id": agent.project_id,
            "target": "http://target.test",
            "config": {"objective": "flag", "ctf_category": "web"},
        }
        agent.objective = "flag"
        agent.brief = ""
        agent.scope = SimpleNamespace(targets=["target.test"])
        agent.binary_mode = False
        agent.benchmark_mode = True
        agent.model = "test-model"
        agent._pass_provider = None
        agent._pass_model = None
        agent._role_provider_cur = ""
        agent._project_skill_names = []
        agent._roles = {
            name: {"prompt": f"{name} static role", "description": name}
            for name in ("lead", "recon", "web-exploit", "research")
        }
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
        agent.ctx = SimpleNamespace(
            project_id=agent.project_id,
            project=agent.project,
            run_id="run-research",
            fanout_roles=list(["recon"] if fanout is None else fanout),
            task_subagents=[],
            delegated_tasks=[],
            goal_reached=False,
            cmd_inflight=0,
            research_pass_n=1,
            research_stall=0,
            mark_activity=lambda: None,
        )
        for patcher in (
            patch.object(agent, "_refresh_focus_graph", new=AsyncMock(return_value=graph)),
            patch.object(agent, "_lead_system", return_value="lead static system"),
            patch.object(agent, "_role_system", side_effect=lambda role: f"{role} static system"),
            patch.object(agent, "_ensure_review_loop", return_value=None),
            patch.object(agent, "_kick_review", return_value=None),
            patch.object(agent, "_reap_idle_workers", new=AsyncMock()),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        return agent

    async def test_no_facts_does_not_start_research(self) -> None:
        agent = self._agent({"nodes": [{"type": "target", "key": "target:1"}]})
        calls: list[str] = []

        async def fake_run_one(role, _system, _instruction, **_kwargs):
            calls.append(role)
            return {"text": "lead done", "tool_uses": 0, "role": role}

        agent._run_one = fake_run_one
        result = await asyncio.wait_for(agent.run_turn("work"), timeout=2)
        self.assertEqual(set(calls), {"lead", "recon"})
        self.assertEqual(result["research_calls"], 0)
        self.assertNotIn("research", result["task_subagents"])
        self.assertFalse(any(kind == "research" for kind, _ in self.events))

    async def test_stall_starts_research_but_no_card_does_not_delegate(self) -> None:
        agent = self._agent({"nodes": [], "intents": []})
        agent.ctx.research_pass_n = 2
        agent.ctx.research_stall = 2
        calls: list[str] = []

        async def fake_run_one(role, _system, instruction, **_kwargs):
            calls.append(role)
            if role == "research":
                self.assertIn("【研究院简报】", instruction)
                self.assertIn("stall:", instruction)
            return {"text": "done", "tool_uses": 0, "role": role}

        agent._run_one = fake_run_one
        result = await asyncio.wait_for(agent.run_turn("work"), timeout=2)
        self.assertEqual(set(calls), {"lead", "recon", "research"})
        self.assertEqual(result["research_calls"], 1)
        self.assertEqual(agent.ctx.delegated_tasks, [])
        self.assertNotIn("web-exploit", calls)
        states = [p.get("status") for kind, p in self.events if kind == "research"]
        self.assertEqual(states, ["triggered", "completed"])
        self.assertEqual(self.events[-1][1].get("new_cards"), 0)

    async def test_qualified_new_card_executes_in_same_turn_drain(self) -> None:
        graph = {"nodes": [{"type": "credential", "key": "cred:admin", "title": "admin"}]}
        agent = self._agent(graph)
        calls: list[tuple[str, str]] = []

        async def fake_run_one(role, _system, instruction, **_kwargs):
            calls.append((role, instruction))
            if role == "research":
                added = method_store.add(agent.workspace_dir, [{
                    "title": "TrustDesk 下载口只读核对",
                    "steps": ["curl -s 'http://target.test/download?f=README'"],
                    "verified": False,
                    "source": "kb",
                }])
                self.assertEqual(len(added["accepted"]), 1)
            await asyncio.sleep(0)
            return {"text": f"{role} done", "tool_uses": 1, "role": role}

        agent._run_one = fake_run_one
        result = await asyncio.wait_for(agent.run_turn("work"), timeout=2)
        roles = [role for role, _ in calls]
        self.assertEqual(roles.count("research"), 1)
        self.assertEqual(roles.count("web-exploit"), 1)
        execution = next(text for role, text in calls if role == "web-exploit")
        self.assertIn("【研究后执行任务】", execution)
        self.assertIn("TrustDesk 下载口只读核对", execution)
        self.assertEqual(agent.ctx.delegated_tasks, [])
        self.assertIn("web-exploit", result["task_subagents"])
        completed = [p for kind, p in self.events if kind == "research" and p.get("status") == "completed"]
        self.assertEqual(completed[0]["new_cards"], 1)
        self.assertTrue(completed[0]["delegated"])

    async def test_entry_prepares_at_stall_zero_only_once_and_keeps_stall_quota(self) -> None:
        graph = {"nodes": [{
            "type": "service", "key": "svc:web", "title": "Server TrustDesk/2.1",
            "verification_status": "verified",
        }]}
        agent = self._agent(graph)
        builds: list[tuple[dict, dict]] = []

        def fake_build(project, retrieved_graph, *, seen, **_kwargs):
            builds.append((project, retrieved_graph))
            self.assertEqual(seen, set())
            return "", [{
                "kind": "card", "term": "网关 归一化", "title": "CD-213 双重解码归一化",
                "path": "playbooks/cards/CD-213-double-decode-normalization.md",
            }]

        with (
            patch.object(research._knowledge, "build", side_effect=fake_build),
            patch.object(session.settings, "research_entry_enabled", True),
            patch.object(session.settings, "research_cooldown_sec", 0),
            patch.object(session.settings, "research_per_run", 2),
        ):
            # pass=1 / stall=0：旧触发器不会启动，确认产品 + 本地命中必须立即给请求。
            self.assertEqual(agent.ctx.research_pass_n, 1)
            self.assertEqual(agent.ctx.research_stall, 0)
            first = await agent._prepare_research(graph)
            self.assertIsNotNone(first)
            self.assertTrue(first[0].startswith("entry:"))
            self.assertIn("CD-213", first[0])
            self.assertEqual(agent._research_run_count, 1)
            self.assertIsNone(await agent._prepare_research(graph))  # 同回合去重
            self.assertEqual(len(builds), 1)

            # entry 用掉公共两次额度中的一次；下一回合仍保留一次 stall 研究。
            agent._research_turn_started = False
            agent.ctx.research_pass_n = 2
            agent.ctx.research_stall = 2
            second = await agent._prepare_research(graph)
            self.assertIsNotNone(second)
            self.assertTrue(second[0].startswith("stall:"))
            self.assertEqual(agent._research_run_count, 2)
            self.assertEqual(agent._research_calls, 2)
            self.assertEqual(len(builds), 1)  # 已有研究运行后不再重复 entry 检索

            agent._research_turn_started = False
            agent.ctx.research_stall = 3
            self.assertIsNone(await agent._prepare_research(graph))

        triggered = [p for kind, p in self.events if kind == "research" and p.get("status") == "triggered"]
        self.assertEqual([p.get("entry") for p in triggered], [True, False])
        self.assertIn("|entry=1|hits=", triggered[0]["signature"])
        self.assertIn("CD-213", triggered[0]["signature"])
        self.assertIn("playbooks/cards/CD-213", triggered[0]["signature"])

    async def test_entry_no_fact_or_no_kb_hit_never_prepares_research(self) -> None:
        no_fact = self._agent({"nodes": [{"type": "target", "title": "TrustDesk/2.1"}]})
        no_fact.project["config"]["description"] = "题面自述：双重解码与网关归一化"
        no_hit = self._agent({"nodes": [{
            "type": "service", "key": "svc:web", "title": "Server TrustDesk/2.1",
            "verification_status": "verified",
        }]})
        builds: list[dict] = []

        def fake_build(project, retrieved_graph, *, seen, **_kwargs):
            self.assertEqual(project, {"config": {}})
            self.assertEqual(seen, set())
            builds.append(retrieved_graph)
            return "", []

        with (
            patch.object(research._knowledge, "build", side_effect=fake_build),
            patch.object(session.settings, "research_entry_enabled", True),
            patch.object(session.settings, "research_per_run", 2),
        ):
            self.assertIsNone(await no_fact._prepare_research(no_fact._refresh_focus_graph.return_value))
            self.assertEqual(builds, [])  # 题面 + target 自述不能进入本地 entry 检索
            graph = {"nodes": no_hit._refresh_focus_graph.return_value["nodes"]}
            self.assertIsNone(await no_hit._prepare_research(graph))
            self.assertEqual(len(builds), 1)

        self.assertEqual(no_fact._research_run_count, 0)
        self.assertEqual(no_hit._research_run_count, 0)
        self.assertFalse(any(
            kind == "research" and p.get("status") == "triggered" for kind, p in self.events
        ))

    async def test_entry_card_uses_unchanged_same_turn_delegate_path(self) -> None:
        graph = {"nodes": [{
            "type": "service", "key": "svc:web", "title": "Server TrustDesk/2.1",
            "detail": "当前题已确认下载入口", "verification_status": "verified",
        }]}
        agent = self._agent(graph)
        calls: list[tuple[str, str]] = []

        def fake_build(_project, _graph, *, seen, **_kwargs):
            self.assertEqual(seen, set())
            return "", [{
                "kind": "card", "term": "网关 归一化", "title": "CD-213 双重解码归一化",
                "path": "playbooks/cards/CD-213-double-decode-normalization.md",
            }]

        async def fake_run_one(role, _system, instruction, **_kwargs):
            calls.append((role, instruction))
            if role == "research":
                self.assertIn("entry:", instruction)
                self.assertIn("CD-213", instruction)
                self.assertIn("playbooks/cards/CD-213", instruction)
                self.assertIn("http://target.test", instruction)  # 仍是当前题
                self.assertIn("当前题已确认下载入口", instruction)  # 仍是当前证据
                added = method_store.add(agent.workspace_dir, [{
                    "title": "当前 TrustDesk 入口只读核对",
                    "steps": ["curl -s 'http://target.test/download?f=README'"],
                    "verified": False, "source": "kb",
                }])
                self.assertEqual(len(added["accepted"]), 1)
            await asyncio.sleep(0)
            return {"text": f"{role} done", "tool_uses": 1, "role": role}

        agent._run_one = fake_run_one
        with patch.object(research._knowledge, "build", side_effect=fake_build):
            result = await asyncio.wait_for(agent.run_turn("work"), timeout=2)
        roles = [role for role, _ in calls]
        self.assertEqual(roles.count("research"), 1)
        self.assertEqual(roles.count("web-exploit"), 1)
        execution = next(text for role, text in calls if role == "web-exploit")
        self.assertIn("【研究后执行任务】", execution)
        self.assertIn("当前 TrustDesk 入口只读核对", execution)
        self.assertEqual(agent.ctx.delegated_tasks, [])
        self.assertIn("web-exploit", result["task_subagents"])

    async def test_project_agent_cursor_enforces_one_per_turn_and_run_cap(self) -> None:
        agent = self._agent({"nodes": []})
        agent.ctx.research_pass_n = 2
        with (
            patch.object(session.settings, "research_cooldown_sec", 0),
            patch.object(session.settings, "research_per_run", 2),
        ):
            agent.ctx.research_stall = 1
            first = await agent._prepare_research({"nodes": []})
            self.assertIsNotNone(first)
            self.assertIsNone(await agent._prepare_research({"nodes": []}))

            agent._research_turn_started = False
            agent.ctx.research_stall = 2
            second = await agent._prepare_research({"nodes": []})
            self.assertIsNotNone(second)

            agent._research_turn_started = False
            agent.ctx.research_stall = 3
            self.assertIsNone(await agent._prepare_research({"nodes": []}))
        self.assertEqual(agent._research_run_count, 2)
        self.assertEqual(agent._research_calls, 2)

    async def test_stall_threshold_one_does_not_start_two_starts(self) -> None:
        agent = self._agent({"nodes": []})
        agent.ctx.research_pass_n = 2
        with (
            patch.object(session.settings, "research_stall_turns", 2),
            patch.object(session.settings, "research_cooldown_sec", 0),
        ):
            with patch("ctfagent.engine.loop._analysis_stall", return_value=1):
                _set_research_context(agent, {"nodes": []}, 1, 2)
            self.assertEqual(agent.ctx.research_stall, 0)
            self.assertIsNone(await agent._prepare_research({"nodes": []}))

            _set_research_context(agent, {"nodes": []}, 2, 2)
            self.assertEqual(agent.ctx.research_stall, 0)
            self.assertIsNone(await agent._prepare_research({"nodes": []}))
            _set_research_context(agent, {"nodes": []}, 3, 2)
            self.assertEqual(agent.ctx.research_stall, 2)
            self.assertIsNotNone(await agent._prepare_research({"nodes": []}))
        self.assertEqual(agent._research_calls, 1)

    async def test_research_timeout_does_not_kill_lead_turn(self) -> None:
        agent = self._agent({"nodes": []})
        agent.ctx.research_pass_n = 2
        agent.ctx.research_stall = 2
        lead_finished = False

        async def fake_run_one(role, _system, _instruction, **_kwargs):
            nonlocal lead_finished
            if role == "research":
                await asyncio.sleep(2)
            else:
                await asyncio.sleep(0.08)
                lead_finished = True
            return {"text": "lead survived", "tool_uses": 0, "role": role}

        agent._run_one = fake_run_one
        with patch.object(session.settings, "research_timeout_sec", 0.01):
            result = await asyncio.wait_for(agent.run_turn("work"), timeout=1)
        self.assertTrue(lead_finished)
        self.assertIn("lead survived", result["text"])
        failures = [p for kind, p in self.events if kind == "research" and p.get("status") == "failed"]
        self.assertEqual(failures[0]["error"], "timeout")

    async def test_close_research_session_spares_lead_and_workers(self) -> None:
        agent = self._agent({"nodes": []})

        class FakeSession:
            def __init__(self, role):
                self.role = role
                self.closed = False

            async def close(self):
                self.closed = True

        lead, recon, worker = FakeSession("lead"), FakeSession("recon"), FakeSession("research")
        agent._sessions = [lead, recon, worker]
        agent._pi_pool = {"lead": lead, "recon": recon, "research": worker}
        await agent._close_research_session()
        self.assertTrue(worker.closed)
        self.assertFalse(lead.closed)
        self.assertFalse(recon.closed)
        self.assertEqual(agent._sessions, [lead, recon])


class ResearchToolBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.pid = "p-research-tools"
        self.calls: list[tuple[str, dict]] = []

        names = set(research.RESEARCH_TOOL_NAMES) | {
            "report_flag", "delegate", "add_node", "report_finding", "write_file",
        }
        tools = {}
        for current_name in names:
            # 默认值绑定当前循环变量，避免 late binding 混用工具名。
            async def handler(args, _name=current_name):
                self.calls.append((_name, dict(args)))
                return {"content": [{"type": "text", "text": "ok"}]}
            tools[current_name] = handler
        mcp_http._TOOLS[self.pid] = tools
        defs = [{"name": name, "description": "", "inputSchema": {}} for name in names]
        mcp_http._DEFS[self.pid] = defs
        mcp_http._RESEARCH_TOOLS[self.pid] = tools
        mcp_http._RESEARCH_DEFS[self.pid] = defs
        self.addCleanup(mcp_http._TOOLS.pop, self.pid, None)
        self.addCleanup(mcp_http._DEFS.pop, self.pid, None)
        self.addCleanup(mcp_http._RESEARCH_TOOLS.pop, self.pid, None)
        self.addCleanup(mcp_http._RESEARCH_DEFS.pop, self.pid, None)

    async def _call(self, name: str, args: dict) -> dict:
        return await mcp_http._dispatch(self.pid, {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }, role="research")

    async def test_list_and_forged_dispatch_share_strict_whitelist(self) -> None:
        defs = await mcp_http._merged_defs(self.pid, "research")
        self.assertEqual({d["name"] for d in defs}, set(research.RESEARCH_TOOL_NAMES))
        for name in ("report_flag", "delegate", "add_node", "report_finding", "write_file"):
            out = await self._call(name, {})
            self.assertTrue(out["result"]["isError"])
        self.assertEqual(self.calls, [])

    async def test_http_is_get_head_only_and_run_cmd_is_local_readonly(self) -> None:
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            out = await self._call("http_request", {"url": "http://target.test", "method": method})
            self.assertTrue(out["result"]["isError"])
        out = await self._call("http_request", {
            "url": "http://target.test", "method": "GET",
            "headers": '{"X-HTTP-Method-Override":"POST"}',
        })
        self.assertTrue(out["result"]["isError"])
        for command in (
            "nmap -sS target.test", "hydra -l admin -P passwords target.test",
            "python3 -c 'open(\"x\",\"w\").write(1)'", "cat BRIEF.md; touch pwned",
            "find . -delete", "curl http://target.test",
            "rg --pre='touch pwned' pattern .", "sort -oowned input",
        ):
            out = await self._call("run_cmd", {"command": command})
            self.assertTrue(out["result"]["isError"], command)
        self.assertEqual(self.calls, [])

        for name, args in (
            ("http_request", {"url": "http://target.test", "method": "GET"}),
            ("http_request", {"url": "http://target.test", "method": "HEAD"}),
            ("run_cmd", {"command": "cat BRIEF.md"}),
            ("run_cmd", {"command": "nmap --version"}),
        ):
            out = await self._call(name, args)
            self.assertFalse(out["result"]["isError"])
        self.assertEqual(len(self.calls), 4)


class ResearchAutoFlagBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_research_output_never_submits_but_worker_still_does(self) -> None:
        from ..engine.intent_gate import tool_caller_role
        ctx = SimpleNamespace(
            project_id="p-auto-flag", run_id="r", objective="flag",
            benchmark={"unique_code": "challenge"}, flags_captured=[],
            _auto_flag_seen=set(), _auto_flag_pending=[], _last_flag_submit_at=0.0,
            active_host="target.test",
        )
        calls: list[dict] = []

        async def submitter(args):
            calls.append(dict(args))
            return {"content": [{"type": "text", "text": "✅ 已提交"}]}

        token = tool_caller_role.set("research")
        try:
            research_note = await agent_tools._auto_submit_flags(
                ctx, submitter, "HTTP 200 flag{research_must_not_submit}", {"url": "http://target.test"},
            )
        finally:
            tool_caller_role.reset(token)
        self.assertEqual(research_note, "")
        self.assertEqual(calls, [])

        token = tool_caller_role.set("recon")
        try:
            with patch.object(agent_tools, "_flag_accepted_elsewhere", new=AsyncMock(return_value=False)):
                worker_note = await agent_tools._auto_submit_flags(
                    ctx, submitter, "HTTP 200 flag{worker_can_submit}", {"url": "http://target.test"},
                )
        finally:
            tool_caller_role.reset(token)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["flag"], "flag{worker_can_submit}")
        self.assertIn("自动", worker_note)


class ResearchBudgetTests(unittest.IsolatedAsyncioTestCase):
    async def test_tool_budget_blocks_more_research_but_allows_method_submission(self) -> None:
        from . import mcp_http
        from ..config import settings

        pid = "p-research-budget"
        mcp_http.reset_research_budget(pid)

        async def ok(_args):
            return {"content": [{"type": "text", "text": "ok"}]}

        mcp_http._RESEARCH_TOOLS[pid] = {"kb_search": ok, "submit_methods": ok}
        self.addCleanup(mcp_http._RESEARCH_TOOLS.pop, pid, None)
        self.addCleanup(mcp_http.reset_research_budget, pid)
        with patch.object(settings, "research_max_tool_calls", 2):
            for _ in range(2):
                out = await mcp_http._dispatch(pid, {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "kb_search", "arguments": {"query": "x"}},
                }, role="research")
                self.assertFalse(out["result"]["isError"])
            out = await mcp_http._dispatch(pid, {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "kb_search", "arguments": {"query": "x"}},
            }, role="research")
            self.assertTrue(out["result"]["isError"])
            self.assertIn("研究工具预算已用完", str(out))
            out = await mcp_http._dispatch(pid, {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "submit_methods", "arguments": {"methods": []}},
            }, role="research")
            self.assertFalse(out["result"]["isError"])


class _FakePi:
    created: list["_FakePi"] = []

    def __init__(self, **kwargs):
        self.role = kwargs["role"]
        self.provider = kwargs["provider"]
        self.model = kwargs["model"]
        self.system_prompt = kwargs["system_prompt"]
        self.prompt_rounds = 0
        self.tool_uses = 0
        self.closed = False
        self.instructions: list[str] = []
        self.run_id = kwargs.get("run_id")
        self.on_activity = kwargs.get("on_activity")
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
        return "ok"


class FocusedPromptTests(unittest.IsolatedAsyncioTestCase):
    async def test_focus_changes_instruction_not_process_and_route_change_restarts(self) -> None:
        agent = object.__new__(ProjectAgent)
        agent.project_id = "p-focus"
        agent.workspace_dir = tempfile.mkdtemp(prefix="ctf-focus-")
        agent.project = {"id": "p-focus", "config": {"objective": "flag"}}
        agent.objective = "flag"
        agent.brief = ""
        agent.binary_mode = False
        agent.scope = SimpleNamespace(targets=[])
        agent._roles = {"web-exploit": {"prompt": "static"}}
        agent._worker_templates = {}
        agent._project_skill_names = []
        agent._sessions = []
        agent._pi_pool = {}
        agent._pi_locks = {}
        agent._prompt_locks = {}
        agent._pass_provider = None
        agent._pass_model = None
        agent._role_provider_cur = ""
        agent.model = "model-v1"
        agent.ctx = SimpleNamespace(run_id="r", mark_activity=lambda: None, primary_port=None)
        route = [("provider-v1", "model-v1")]
        _FakePi.created.clear()

        def focused(role, *, focus="", **_kwargs):
            return f"ROUTES[{role}]={focus}"

        def static_system(*_args, **kwargs):
            self.assertEqual(kwargs.get("focus"), "")
            return "STATIC SYSTEM"

        with (
            patch.object(session, "PiSession", _FakePi),
            patch.object(session, "resolve_pi_route", side_effect=lambda *_args: route[0]),
            patch.object(session, "skill_abs_paths", return_value=[]),
            patch.object(session, "build_system_prompt", side_effect=static_system),
            patch("ctfagent.agents.prompts.worker_capability_block", side_effect=focused),
            patch.object(session.settings, "session_max_rounds", 10),
        ):
            agent._focus_graph_lines = ["old shape"]
            system1 = agent._lead_system()
            await agent._run_one("web-exploit", system1, "turn one")
            first = _FakePi.created[0]
            agent._focus_graph_lines = ["new precise route"]
            system2 = agent._lead_system()
            await agent._run_one("web-exploit", system2, "turn two")
            self.assertEqual(system1, system2)
            self.assertEqual(len(_FakePi.created), 1)
            self.assertIn("old shape", first.instructions[0])
            self.assertIn("new precise route", first.instructions[1])

            route[0] = ("provider-v2", "model-v2")
            await agent._run_one("web-exploit", system2, "turn three")
            self.assertEqual(len(_FakePi.created), 2)
            self.assertTrue(first.closed)

    def test_research_wrapup_marks_and_loop_context(self) -> None:
        self.assertTrue(role_wrote_turn_done("研究完成。", role="research"))
        self.assertTrue(role_wrote_turn_done("Research complete.", role="research"))
        agent = SimpleNamespace(ctx=SimpleNamespace(
            flags_correct=0, _research_progress_keys=set(),
        ))
        _set_research_context(agent, {"nodes": []}, 3, 2)
        self.assertEqual(agent.ctx.research_pass_n, 2)
        self.assertEqual(agent.ctx.research_stall, 0)
        _set_research_context(agent, {"nodes": []}, 4, 2)
        self.assertEqual(agent.ctx.research_stall, 2)


class ResearchSystemPromptTests(unittest.IsolatedAsyncioTestCase):
    async def test_research_system_has_no_full_attack_route_catalog(self) -> None:
        # 与正式角色装配使用同一个 _render_worker_capability 路径。
        from .session import ProjectAgent
        from .prompts import build_subagents
        agent = object.__new__(ProjectAgent)
        agent._roles = build_subagents("flag")
        agent._worker_templates = {}
        agent.workspace_dir = "/tmp/research-system"
        agent._project_cfg = lambda: {"ctf_category": "web"}
        text = agent._research_system()
        self.assertNotIn("anvil_setBalance", text)
        self.assertNotIn("共 179 条路由", text)
        self.assertIn("submit_methods", text)
        self.assertIn("GET/HEAD", text)


if __name__ == "__main__":
    unittest.main()
