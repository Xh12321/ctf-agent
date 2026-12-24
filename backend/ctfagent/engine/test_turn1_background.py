"""Turn-1 并行探测与后台御主的回归测试。"""
from __future__ import annotations

import asyncio
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from . import loop as L
from .ai_supervisor import SUPERVISOR_SYSTEM


class OpeningProbeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.project = {"id": "p-turn1", "target": "10.0.0.8:80", "config": {}}
        self.settings = [
            patch.object(L.settings, "entry_probe_timeout_sec", 0.5),
            patch.object(L.settings, "entry_probe_connect_timeout_sec", 0.05),
            patch.object(L.settings, "scout_budget_sec", 0.5),
            patch.object(L.settings, "scout_redis_budget_sec", 0.5),
        ]
        for patcher in self.settings:
            patcher.start()

    def tearDown(self) -> None:
        for patcher in reversed(self.settings):
            patcher.stop()

    async def test_three_probes_run_in_parallel_and_hits_are_injected(self) -> None:
        from .. import entry_probe
        from .. import scout

        started: list[str] = []

        async def entry(*_args, **_kwargs):
            started.append("entry")
            await asyncio.sleep(0.12)
            return "【开局探测】HTTP 200"

        async def ssh(*_args, **_kwargs):
            started.append("ssh")
            await asyncio.sleep(0.12)
            return [{
                "status": "ok", "host": "10.0.0.8", "port": 22,
                "user": "root", "password": "do-not-render-me",
            }]

        async def redis(*_args, **_kwargs):
            started.append("redis")
            await asyncio.sleep(0.12)
            return [{
                "status": "ok", "host": "10.0.0.8", "port": 6379,
                "auth_required": False,
            }]

        batch = L._OpeningProbeBatch("p-turn1", "r-parallel")
        try:
            with (
                patch.object(entry_probe, "signature", return_value="parallel-sig"),
                patch.object(entry_probe, "probe_and_record", new=entry),
                patch.object(scout, "probe_and_record", new=ssh),
                patch.object(scout, "redis_probe_and_record", new=redis),
            ):
                before = time.monotonic()
                text = await L._entry_probe_note(
                    self.project, "p-turn1", "r-parallel", 1, 0, batch=batch,
                )
                elapsed = time.monotonic() - before
            self.assertLess(elapsed, 0.30, f"三路疑似串行：{elapsed:.3f}s")
            self.assertEqual(set(started), {"entry", "ssh", "redis"})
            self.assertIn("【开局探测】", text)
            self.assertIn("SSH 可登录：root@10.0.0.8:22", text)
            self.assertIn("Redis 无需认证：10.0.0.8:6379", text)
            self.assertNotIn("do-not-render-me", text)
            self.assertTrue(batch.take_graph_dirty())
            self.assertFalse(batch.take_graph_dirty())
        finally:
            await batch.cancel()

    async def test_slow_scouts_finish_in_background_for_next_turn(self) -> None:
        from .. import entry_probe
        from .. import scout

        async def entry(*_args, **_kwargs):
            return "入口已完成"

        async def slow_ssh(*_args, **_kwargs):
            await asyncio.sleep(0.22)
            return [{"status": "ok", "host": "10.0.0.8", "port": 22, "user": "ops"}]

        async def slow_redis(*_args, **_kwargs):
            await asyncio.sleep(0.22)
            return [{
                "status": "ok", "host": "10.0.0.8", "port": 6379,
                "auth_required": True,
            }]

        batch = L._OpeningProbeBatch("p-turn1", "r-slow")
        try:
            with (
                patch.object(entry_probe, "signature", return_value="slow-sig"),
                patch.object(entry_probe, "probe_and_record", new=entry),
                patch.object(scout, "probe_and_record", new=slow_ssh),
                patch.object(scout, "redis_probe_and_record", new=slow_redis),
            ):
                before = time.monotonic()
                first = await L._entry_probe_note(
                    self.project, "p-turn1", "r-slow", 1, 0, batch=batch,
                )
                elapsed = time.monotonic() - before
                self.assertLess(elapsed, 0.15, f"lead 等待了慢 scout：{elapsed:.3f}s")
                self.assertEqual(first, "入口已完成")
                self.assertTrue(any(not task.done() for task in batch.tasks.values()))
                await asyncio.sleep(0.26)
                second = await L._entry_probe_note(
                    self.project, "p-turn1", "r-slow", 2, 1, batch=batch,
                )
            self.assertIn("ops@10.0.0.8:22", second)
            self.assertIn("Redis AUTH 可登录", second)
            self.assertNotIn("入口已完成", second, "已消费文本不能重复注入")
        finally:
            await batch.cancel()

    async def test_probe_writes_then_graph_refresh_then_knowledge(self) -> None:
        from .. import entry_probe
        from ..agents import prompts as prompt_mod

        stale = {"nodes": []}
        fresh = {"nodes": [{
            "key": "credential:ssh:10.0.0.8:22", "type": "credential",
            "title": "SSH 可登录",
        }]}
        writes: list[str] = []
        knowledge_graphs: list[dict] = []

        async def entry(*_args, **_kwargs):
            writes.append("db-write")
            return "入口新事实"

        async def get_graph(_project_id):
            self.assertEqual(writes, ["db-write"])
            return fresh

        async def knowledge(_project, _pid, _agent, _rid, graph, *, turn=0):
            del turn
            knowledge_graphs.append(graph)
            return "按新图命中的知识"

        batch = L._OpeningProbeBatch("p-turn1", "r-graph")
        agent = SimpleNamespace(ctx=SimpleNamespace(), brief="old")
        try:
            with (
                patch.object(entry_probe, "signature", return_value="graph-sig"),
                patch.object(entry_probe, "probe_and_record", new=entry),
                patch.object(L.settings, "scout_ssh_quick", False),
                patch.object(L.settings, "scout_redis_quick", False),
                patch.object(L.gstore, "get_graph", new=get_graph),
                patch.object(prompt_mod, "build_brief", side_effect=lambda _p, graph: f"brief:{len(graph['nodes'])}"),
                patch.object(L, "_knowledge_note", new=knowledge),
            ):
                graph, probe_text, kb_text = await L._probe_and_knowledge_note(
                    self.project, "p-turn1", agent, "r-graph", 1, 0, batch, stale,
                )
            self.assertIs(graph, fresh)
            self.assertEqual(knowledge_graphs, [fresh])
            self.assertEqual(probe_text, "入口新事实")
            self.assertEqual(kb_text, "按新图命中的知识")
            self.assertEqual(agent.brief, "brief:1")
        finally:
            await batch.cancel()


class SupervisorBackgroundTests(unittest.IsolatedAsyncioTestCase):
    def _supervisor(self):
        return SimpleNamespace(
            active_steer="旧方案继续", binding=object(), pending_steer=None,
            force_bundle_review=False, last_fail_ts=0.0,
        )

    async def test_long_call_does_not_block_worker_and_is_deduped(self) -> None:
        supervisor = self._supervisor()
        old_binding = supervisor.binding
        started = asyncio.Event()
        release = asyncio.Event()
        finished = asyncio.Event()
        calls: list[int] = []

        async def evaluate(**kwargs):
            calls.append(kwargs["turn"])
            started.set()
            await release.wait()
            supervisor.pending_steer = "下一回合新方案"
            finished.set()

        background = L._SupervisorBackground(supervisor, "p-turn1", "r-sup")
        with patch.object(L, "_evaluate_supervisor", new=evaluate):
            before = time.monotonic()
            self.assertTrue(background.schedule(
                turn=1, graph={"nodes": []}, flags=0,
            ))
            self.assertLess(time.monotonic() - before, 0.05)
            await asyncio.wait_for(started.wait(), 0.2)
            self.assertFalse(background.consume(), "未完成结果不能阻塞或消费")
            self.assertFalse(background.schedule(turn=1, graph={"nodes": []}, flags=0))
            self.assertFalse(background.schedule(
                turn=2, flags=0,
                graph={"nodes": [{
                    "key": "credential:new", "type": "credential",
                }]},
            ), "在飞期间不能重复拉起")
            self.assertTrue(background.review_pending, "关键新事实应保留下次强制复核")
            self.assertEqual(calls, [1])
            self.assertIs(supervisor.binding, old_binding)
            self.assertEqual(supervisor.active_steer, "旧方案继续")
            release.set()
            await asyncio.wait_for(finished.wait(), 0.2)
            await asyncio.sleep(0)
            self.assertTrue(background.consume())
            self.assertEqual(supervisor.pending_steer, "下一回合新方案")
            self.assertTrue(supervisor.force_bundle_review)
            self.assertIs(supervisor.binding, old_binding)
        await background.cancel()

    async def test_total_timeout_cancels_evaluation_and_releases_lock(self) -> None:
        supervisor = self._supervisor()
        cancelled = asyncio.Event()

        async def evaluate(**_kwargs):
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        background = L._SupervisorBackground(supervisor, "p-turn1", "r-timeout")
        with (
            patch.object(L, "_evaluate_supervisor", new=evaluate),
            patch.object(L.settings, "supervisor_timeout_sec", 0.03),
            patch.object(L, "emit", new=AsyncMock()),
        ):
            self.assertTrue(background.schedule(turn=1, graph={"nodes": []}, flags=0))
            task = background._task
            self.assertIsNotNone(task)
            await asyncio.wait_for(asyncio.shield(task), 0.3)
            await asyncio.wait_for(cancelled.wait(), 0.1)
            self.assertTrue(task.done())
            self.assertTrue(background.consume())
            self.assertFalse(background.in_flight)
        await background.cancel()

    async def test_cancel_is_prompt_and_safe_to_repeat(self) -> None:
        supervisor = self._supervisor()
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def evaluate(**_kwargs):
            started.set()
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        background = L._SupervisorBackground(supervisor, "p-turn1", "r-cancel")
        with (
            patch.object(L, "_evaluate_supervisor", new=evaluate),
            patch.object(L.settings, "supervisor_timeout_sec", 30.0),
        ):
            background.schedule(turn=1, graph={"nodes": []}, flags=0)
            await asyncio.wait_for(started.wait(), 0.2)
            before = time.monotonic()
            await background.cancel()
            self.assertLess(time.monotonic() - before, 0.3)
            await asyncio.wait_for(cancelled.wait(), 0.1)
            await background.cancel()
            self.assertFalse(background.in_flight)
            self.assertFalse(background.consume())


class LoopSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = Path(L.__file__).read_text(encoding="utf-8")

    def test_worker_reuses_already_computed_notes(self) -> None:
        start = self.source.index('worker_view = "worker"')
        end = self.source.index("result = await _run_turn_guarded(", start)
        block = self.source[start:end]
        for forbidden in ("_entry_probe_note(", "_knowledge_note(", "_handoff_note("):
            self.assertNotIn(forbidden, block)
        for local in ("_probe_text", "_kb_auto_text", "_handoff_text", "_kb_text"):
            self.assertIn(local, block)

    def test_loop_uses_coalesced_autopilot_wake(self) -> None:
        self.assertIn("bmk.request_autopilot_wake(parent_id)", self.source)
        self.assertNotIn("asyncio.create_task(bmk.autopilot_tick(parent_id))", self.source)

    def test_supervisor_prompt_names_real_knowledge_tools(self) -> None:
        self.assertNotIn("WebSearch", SUPERVISOR_SYSTEM)
        self.assertIn("kb_search", SUPERVISOR_SYSTEM)
        self.assertIn("vuln_search", SUPERVISOR_SYSTEM)


if __name__ == "__main__":
    unittest.main()
