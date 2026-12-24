"""运行时 token 口径：累计账单与最近上下文窗口必须分离。"""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from . import session as session_mod
from .pi_runtime import PiSession
from .session import ProjectAgent


class _PooledSession:
    def __init__(self) -> None:
        self.role = "web-exploit"
        self.provider = "deepseek"
        self.model = "deepseek-flash"
        self.run_id = "run-token-window"
        self.on_activity = None
        self._emit = None
        self._system_prompt_hash = hashlib.sha256(b"system").hexdigest()
        self.cumulative_tokens = 900_000
        self.total_tokens = 900_000
        self.last_context_tokens = 40
        self.prompt_rounds = 8
        self.usage_seen = True
        self.closed = False

    def alive(self) -> bool:
        return not self.closed

    async def close(self) -> None:
        self.closed = True


class TokenWindowTests(unittest.IsolatedAsyncioTestCase):
    async def test_cold_start_and_billing_watermark_are_distinct(self) -> None:
        events = []

        async def emit(_pid, kind, payload, run_id=None):
            events.append((kind, payload))

        with tempfile.TemporaryDirectory() as tmp:
            sess = PiSession(
                cwd=tmp, system_prompt="system", role="web-exploit",
                provider="deepseek", model="deepseek-flash",
                project_id="p-token-window", emit=emit,
            )
            self.assertEqual(sess.cumulative_tokens, 0)
            self.assertEqual(sess.total_tokens, 0)
            self.assertEqual(sess.last_context_tokens, 0)

            for total in (70, 50):
                await sess._note_usage({
                    "role": "assistant", "usage": {"totalTokens": total},
                }, "message_end")

        self.assertEqual(sess.cumulative_tokens, 120)
        self.assertEqual(sess.total_tokens, 120)  # 旧账单别名仍兼容
        self.assertEqual(sess.last_context_tokens, 50)
        usage = [payload for kind, payload in events if kind == "usage"][-1]
        self.assertEqual(usage["total"], 50)  # 旧事件字段口径不变
        self.assertEqual(usage["cumulative_tokens"], 120)
        self.assertEqual(usage["last_context_tokens"], 50)

    async def test_large_billing_total_does_not_rotate_small_context(self) -> None:
        pooled = _PooledSession()
        agent = object.__new__(ProjectAgent)
        agent.project_id = "p-token-window"
        agent.workspace_dir = tempfile.gettempdir()
        agent.model = "deepseek-flash"
        agent._pi_pool = {"web-exploit": pooled}
        agent._pi_locks = {}
        agent._sessions = [pooled]
        agent._pass_provider = None
        agent._pass_model = None
        agent._role_provider_cur = "deepseek"
        agent.ctx = SimpleNamespace(run_id="run-token-window", mark_activity=lambda: None)

        with (
            patch.object(session_mod, "resolve_pi_route", return_value=("deepseek", "deepseek-flash")),
            patch.object(session_mod.settings, "session_token_budget", 100),
            patch.object(session_mod.settings, "session_max_rounds", 10),
        ):
            got = await agent._acquire_pi("web-exploit", "system")

        self.assertIs(got, pooled)
        self.assertFalse(pooled.closed)


if __name__ == "__main__":
    unittest.main()
