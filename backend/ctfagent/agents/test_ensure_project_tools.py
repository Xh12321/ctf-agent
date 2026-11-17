"""猎面停后复核仍能调工具（2026-11-17 借鉴上游 2.0 ensure_project_tools）。

背景：工具表原本只由猎面会话 `register_project_mcp` 登记；
`session.close()` 注销后 `schedule_drain` 仍会把复核队列跑完，
但此时复核调工具会拿到 404 —— 队列里的二次验证白排。
新契约：端点发现工具表缺失时，按项目从库现场重建。
"""
from __future__ import annotations

import asyncio
import inspect
import unittest

from ctfagent.agents import mcp_http


class EnsureProjectToolsTests(unittest.TestCase):
    def test_ensure_is_awaitable(self):
        """必须是 async：端点里要 await，不能阻塞事件循环去跑 loop。"""
        self.assertTrue(inspect.iscoroutinefunction(mcp_http.ensure_project_tools))

    def test_registered_project_needs_no_rebuild(self):
        ctx = object.__new__(mcp_http.AgentContext)
        pid = "_test_ensure_registered"
        mcp_http._CTX[pid] = ctx
        try:
            self.assertTrue(asyncio.run(mcp_http.ensure_project_tools(pid)))
        finally:
            mcp_http._CTX.pop(pid, None)

    def test_missing_project_returns_false_not_raise(self):
        """库里没有这个项目时返回 False（端点据此回 404），不能抛。"""
        self.assertFalse(asyncio.run(mcp_http.ensure_project_tools("_no_such_project_xyz")))
        self.assertNotIn("_no_such_project_xyz", mcp_http._CTX)

    def test_endpoints_call_ensure(self):
        """三个入口都必须走补登记，否则停猎后复核仍会 404。"""
        for fn in (mcp_http.mcp_endpoint, mcp_http.list_agent_tools,
                   mcp_http.call_agent_tool):
            src = inspect.getsource(fn)
            self.assertIn("ensure_project_tools", src, f"{fn.__name__} 未走补登记")

    def test_unregister_then_ensure_does_not_resurrect_state(self):
        """注销后 _CTX 为空；ensure 对不存在的项目不得凭空造上下文。"""
        pid = "_test_unregister"
        ctx = object.__new__(mcp_http.AgentContext)
        mcp_http._CTX[pid] = ctx
        mcp_http._TOOLS[pid] = {}
        mcp_http.unregister_project_mcp(pid)
        self.assertNotIn(pid, mcp_http._CTX)
        self.assertFalse(asyncio.run(mcp_http.ensure_project_tools(pid)))


if __name__ == "__main__":
    unittest.main()