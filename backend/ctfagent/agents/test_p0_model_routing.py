"""P0：原子模型路由、Pi 池生命周期、动态 prompt 与一次性事件回归。"""
from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from ..scope import Scope
from . import pi_runtime
from .session import ProjectAgent, _brief_looks_binary


class _FakePiSession:
    created: list["_FakePiSession"] = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.role = kwargs["role"]
        self.provider = kwargs["provider"]
        self.model = kwargs["model"]
        self.system_prompt = kwargs["system_prompt"]
        self.prompt_rounds = 0
        self.closed = False
        self.started = False
        self.abort_count = 0
        self.run_id = kwargs.get("run_id")
        self.on_activity = kwargs.get("on_activity")
        self._emit = kwargs.get("emit")
        self.__class__.created.append(self)

    def alive(self) -> bool:
        return not self.closed

    async def start(self) -> None:
        self.started = True

    async def close(self) -> None:
        self.closed = True

    async def abort(self) -> None:
        self.abort_count += 1


def _agent(model: str = "") -> ProjectAgent:
    agent = object.__new__(ProjectAgent)
    agent.project_id = "p-route"
    agent.workspace_dir = "/tmp/p-route"
    agent._project_skill_names = []
    agent._pi_pool = {}
    agent._pi_locks = {}
    agent._sessions = []
    agent._pass_provider = None
    agent._pass_model = None
    agent._role_provider_cur = ""
    agent.model = model
    agent.last_session_id = None
    agent._connected = False
    agent.ctx = SimpleNamespace(run_id="run-1", mark_activity=lambda: None)
    return agent


@contextmanager
def _routes(
    *,
    console_provider: str = "console-profile",
    console_model: str = "console-model",
    role=("", ""),
    env: dict[str, str] | None = None,
):
    data = {"defaultProvider": console_provider, "defaultModel": console_model, "providers": {}}
    role_patch = (
        patch.object(pi_runtime, "role_route", side_effect=role)
        if callable(role) else patch.object(pi_runtime, "role_route", return_value=role)
    )
    with (
        patch.object(pi_runtime, "load_pi_models", return_value=data),
        role_patch,
        patch.dict(os.environ, env or {}, clear=True),
        patch("ctfagent.agents.session.skill_abs_paths", return_value=[]),
        patch("ctfagent.agents.session.PiSession", _FakePiSession),
    ):
        _FakePiSession.created.clear()
        yield


class ModelRoutingTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_env_beats_role_project_and_console(self) -> None:
        agent = _agent("project-model")
        with _routes(
            role=("role-profile", "role-model"),
            env={"CTF_AGENT_PI_PROVIDER": "env-profile", "CTF_AGENT_PI_MODEL": "env-model"},
        ):
            sess = await agent._acquire_pi("lead", "prompt")
        self.assertEqual((sess.provider, sess.model), ("env-profile", "env-model"))

    async def test_bootstrap_env_and_settings_default_do_not_hide_console(self) -> None:
        agent = _agent()
        with _routes(env={
            "CTF_AGENT_PI_PROVIDER": "deepseek",
            "CTF_AGENT_PI_MODEL": "deepseek-flash",
        }), patch.object(pi_runtime.settings, "pi_model", "deepseek-flash"):
            sess = await agent._acquire_pi("lead", "prompt")
        self.assertEqual((sess.provider, sess.model), ("console-profile", "console-model"))

    async def test_bootstrap_env_does_not_hide_role_or_project(self) -> None:
        env = {
            "CTF_AGENT_PI_PROVIDER": "deepseek",
            "CTF_AGENT_PI_MODEL": "deepseek-flash",
        }
        with _routes(role=("role-profile", "role-model"), env=env):
            routed = await _agent("project-model")._acquire_pi("recon", "prompt")
        self.assertEqual((routed.provider, routed.model), ("role-profile", "role-model"))
        with _routes(env=env):
            project = await _agent("project-model")._acquire_pi("lead", "prompt")
        self.assertEqual((project.provider, project.model), ("console-profile", "project-model"))

    async def test_model_only_env_inherits_console_not_role_provider(self) -> None:
        agent = _agent("project-model")
        with _routes(
            role=("role-profile", "role-model"),
            env={"CTF_AGENT_PI_MODEL": "env-model"},
        ):
            sess = await agent._acquire_pi("lead", "prompt")
        self.assertEqual((sess.provider, sess.model), ("console-profile", "env-model"))

    async def test_role_model_beats_project_and_inherits_console_provider(self) -> None:
        agent = _agent("project-model")
        with _routes(role=("", "role-model")):
            sess = await agent._acquire_pi("recon", "prompt")
        self.assertEqual((sess.provider, sess.model), ("console-profile", "role-model"))

    async def test_complete_role_route_is_kept_as_pair(self) -> None:
        agent = _agent("project-model")
        with _routes(role=("role-profile", "role-model")):
            sess = await agent._acquire_pi("recon", "prompt")
        self.assertEqual((sess.provider, sess.model), ("role-profile", "role-model"))

    async def test_project_or_stall_model_beats_console(self) -> None:
        agent = _agent("project-model")
        with _routes():
            sess = await agent._acquire_pi("lead", "prompt")
        self.assertEqual((sess.provider, sess.model), ("console-profile", "project-model"))

    async def test_stall_update_and_restart_uses_new_model(self) -> None:
        agent = _agent("chain-old")
        with _routes():
            old = await agent._acquire_pi("lead", "prompt")
            agent.model = "chain-new"
            await agent.restart_hunt_sessions()
            new = await agent._acquire_pi("lead", "prompt")
        self.assertTrue(old.closed)
        self.assertIsNot(new, old)
        self.assertEqual((new.provider, new.model), ("console-profile", "chain-new"))

    async def test_begin_fresh_preserves_pooled_process(self) -> None:
        agent = _agent("project-model")
        with _routes():
            first = await agent._acquire_pi("lead", "prompt")
            await agent.begin_fresh_session()
            second = await agent._acquire_pi("lead", "prompt")
        self.assertIs(second, first)
        self.assertEqual(first.abort_count, 1)
        self.assertFalse(first.closed)
        self.assertEqual(len(_FakePiSession.created), 1)

    async def test_restart_closes_hunt_but_preserves_review(self) -> None:
        agent = _agent("project-model")
        with _routes():
            lead = await agent._acquire_pi("lead", "lead prompt")
            review = await agent._acquire_pi("finding-review", "review prompt")
            await agent.restart_hunt_sessions()
            self.assertTrue(lead.closed)
            self.assertFalse(review.closed)
            self.assertIs(agent._pi_pool.get("finding-review"), review)
            self.assertNotIn("lead", agent._pi_pool)
            self.assertEqual(agent._sessions, [review])
            new_lead = await agent._acquire_pi("lead", "lead prompt")
        self.assertIsNot(new_lead, lead)
        self.assertIs(agent._pi_pool.get("finding-review"), review)

    async def test_prompt_change_rebuilds_only_that_role(self) -> None:
        agent = _agent("project-model")
        with _routes():
            lead_v1 = await agent._acquire_pi("lead", "lead v1")
            recon = await agent._acquire_pi("recon", "recon stable")
            lead_v2 = await agent._acquire_pi("lead", "lead v2")
            self.assertTrue(lead_v1.closed)
            self.assertFalse(recon.closed)
            self.assertIs(agent._pi_pool["recon"], recon)
            self.assertEqual(lead_v2.system_prompt, "lead v2")
            again = await agent._acquire_pi("lead", "lead v2")
        self.assertIs(again, lead_v2)
        self.assertEqual(len(_FakePiSession.created), 3)


class PiEventTests(unittest.IsolatedAsyncioTestCase):
    async def test_usage_contains_actual_route(self) -> None:
        events = []

        async def emit(project_id, kind, payload, run_id=None):
            events.append((kind, payload))

        sess = pi_runtime.PiSession(
            cwd="/tmp", system_prompt="x", project_id="p", role="lead",
            provider="actual-profile", model="actual-model", emit=emit,
        )
        await sess._note_usage({
            "role": "assistant",
            "usage": {"input": 7, "output": 3, "totalTokens": 10},
        }, "message_end")
        self.assertEqual(events[0][0], "usage")
        self.assertEqual(events[0][1]["provider"], "actual-profile")
        self.assertEqual(events[0][1]["model"], "actual-model")
        self.assertEqual(events[0][1]["total"], 10)

    async def test_delta_message_end_agent_end_is_one_answer(self) -> None:
        events = []

        async def emit(project_id, kind, payload, run_id=None):
            events.append((kind, payload))

        sess = pi_runtime.PiSession(
            cwd="/tmp", system_prompt="x", project_id="p", role="supervisor",
            tools=False, provider="p", model="m", emit=emit,
        )
        assistant = {
            "role": "assistant",
            "content": [{"type": "text", "text": "Hello"}],
            "stopReason": "stop",
        }
        sequence = [
            {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "Hel"}},
            {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "lo"}},
            {"type": "message_update", "assistantMessageEvent": {"type": "text_end", "content": "Hello"}},
            {"type": "message_end", "message": assistant},
            {"type": "agent_end", "messages": [assistant], "willRetry": False},
        ]
        for event in sequence:
            await sess._on_event(event)
        self.assertEqual(sess.texts, ["Hello"])
        self.assertEqual("".join(sess.texts), "Hello")
        self.assertEqual(
            [payload for kind, payload in events if kind == "text"],
            [{"text": "Hello", "role": "supervisor"}],
        )


class BinaryCategoryGuardTests(unittest.TestCase):
    def _make_agent(self, category: str, description: str) -> ProjectAgent:
        project = {
            "id": f"p-{category or 'unknown'}",
            "name": description,
            "description": description,
            "config": {"objective": "flag", "ctf_category": category},
        }
        with (
            patch("ctfagent.agents.session.build_brief", side_effect=lambda p: p["description"]),
            patch("ctfagent.agents.session.build_subagents", return_value={}),
            patch("ctfagent.agents.session.build_subagent_templates", return_value={}),
            patch("ctfagent.agents.session.project_model", return_value="console-model"),
            patch("ctfagent.agents.session.register_project_mcp"),
            patch.object(ProjectAgent, "_write_brief", return_value=None),
            patch.object(ProjectAgent, "_write_skills", return_value=[]),
            patch.object(pi_runtime.settings, "workspaces_dir", self._tmp.name),
        ):
            return ProjectAgent(project, Scope())

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def test_rsa_and_pcap_do_not_enter_binary_whitelist(self) -> None:
        for category, description in (
            ("crypto", "RSA 参数恢复，请用逆向思维检查脚本"),
            ("misc", "pcap 流量分析，请用逆向思维找 flag"),
        ):
            with self.subTest(category=category):
                agent = self._make_agent(category, description)
                self.assertTrue(_brief_looks_binary(agent.brief))  # 证明旧 heuristic 确实会误判
                self.assertFalse(agent.binary_mode)
                agent.binary_mode = True
                agent.refresh_brief(agent.project)
                self.assertFalse(agent.binary_mode)

    def test_reverse_pwn_and_missing_category_fallback(self) -> None:
        for category in ("reverse", "pwn"):
            with self.subTest(category=category):
                self.assertTrue(self._make_agent(category, "分析附件").binary_mode)
        self.assertTrue(self._make_agent("", "请逆向分析可执行文件").binary_mode)
        self.assertFalse(self._make_agent("", "RSA 参数恢复").binary_mode)


if __name__ == "__main__":
    unittest.main()
