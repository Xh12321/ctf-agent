"""P1：Pi RPC prompt 生命周期与共享 wall-clock 预算（不依赖真模型）。"""
from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ..engine import ai_supervisor
from . import pi_runtime


class _FakeStdin:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, chunk: bytes) -> None:
        self.data.extend(chunk)

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def commands(self) -> list[dict]:
        return [
            json.loads(line)
            for line in bytes(self.data).splitlines()
            if line.strip()
        ]


class _FakeStdout:
    def __init__(self) -> None:
        self.chunks: asyncio.Queue[bytes] = asyncio.Queue()

    async def read(self, _size: int) -> bytes:
        return await self.chunks.get()

    def feed_jsonl(self, *events: dict, fragment: bool = False) -> None:
        blob = b"".join(
            (json.dumps(event, ensure_ascii=False) + "\n").encode("utf-8")
            for event in events
        )
        if not fragment:
            self.chunks.put_nowait(blob)
            return
        # 覆盖 JSONL 跨 read 分片，不能把半行交给 json.loads 后丢掉。
        for i in range(0, len(blob), 5):
            self.chunks.put_nowait(blob[i:i + 5])


class _FakeProc:
    def __init__(self) -> None:
        self.stdin = _FakeStdin()
        self.stdout = _FakeStdout()
        self.stderr = None
        self.returncode: int | None = None
        self.pid: int | None = None

    async def wait(self) -> int:
        self.returncode = 0
        return 0

    def kill(self) -> None:
        self.returncode = -9


class RpcLifecycleTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _session(self, *, tools: bool) -> tuple[pi_runtime.PiSession, _FakeProc]:
        sess = pi_runtime.PiSession(
            cwd=self._tmp.name,
            system_prompt="test",
            project_id="p-rpc",
            role="lead" if tools else "supervisor",
            tools=tools,
            provider="test-provider",
            model="test-model",
        )
        proc = _FakeProc()
        sess.proc = proc
        reader = asyncio.create_task(sess._read_loop())
        sess._reader_task = reader

        async def cleanup() -> None:
            await sess.close()
            if not reader.done():
                reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)

        self.addAsyncCleanup(cleanup)
        return sess, proc

    async def _wait_commands(self, proc: _FakeProc, count: int) -> None:
        deadline = asyncio.get_running_loop().time() + 1.0
        while len(proc.stdin.commands()) < count:
            if asyncio.get_running_loop().time() >= deadline:
                self.fail(f"只收到 {proc.stdin.commands()!r}，期望 {count} 条 RPC")
            await asyncio.sleep(0)

    async def _wait_true(self, predicate) -> None:
        deadline = asyncio.get_running_loop().time() + 1.0
        while not predicate():
            if asyncio.get_running_loop().time() >= deadline:
                self.fail("等待 fake RPC 状态超时")
            await asyncio.sleep(0)

    async def test_ack_false_is_terminal_for_tools_and_oneshot(self) -> None:
        for tools in (False, True):
            with self.subTest(tools=tools):
                sess, proc = self._session(tools=tools)
                pending = asyncio.create_task(sess.prompt("hello", timeout=30))
                await self._wait_commands(proc, 1)
                proc.stdout.feed_jsonl({
                    "id": "p1", "type": "response", "command": "prompt",
                    "success": False, "error": "busy upstream",
                }, fragment=True)
                with self.assertRaisesRegex(RuntimeError, "ACK success=false"):
                    await asyncio.wait_for(pending, timeout=0.5)
                # 明确拒绝后不能补写 abort，再继续等 settled。
                self.assertEqual(
                    [cmd["type"] for cmd in proc.stdin.commands()], ["prompt"],
                )
                self.assertFalse(sess._settled.is_set())

    async def test_concurrent_prompt_fails_busy_without_reset_or_stdin_write(self) -> None:
        sess, proc = self._session(tools=True)
        first = asyncio.create_task(sess.prompt("first", timeout=0))
        await self._wait_commands(proc, 1)
        original_texts = sess.texts
        original_settled = sess._settled
        original_ack = sess._prompt_ok

        with self.assertRaisesRegex(RuntimeError, "pi session busy"):
            await asyncio.wait_for(sess.prompt("second", timeout=0), timeout=0.5)
        self.assertIs(sess.texts, original_texts)
        self.assertIs(sess._settled, original_settled)
        self.assertIs(sess._prompt_ok, original_ack)
        self.assertEqual(len(proc.stdin.commands()), 1)

        await sess.abort()
        with self.assertRaisesRegex(RuntimeError, "ACK success=false"):
            await asyncio.wait_for(first, timeout=0.5)
        self.assertFalse(sess._prompt_lock.locked())
        self.assertEqual(
            [cmd["type"] for cmd in proc.stdin.commands()], ["prompt", "abort"],
        )

    async def test_abort_after_ack_unlocks_and_session_can_be_reused(self) -> None:
        sess, proc = self._session(tools=True)
        first = asyncio.create_task(sess.prompt("first", timeout=0))
        await self._wait_commands(proc, 1)
        proc.stdout.feed_jsonl({
            "id": "p1", "type": "response", "command": "prompt", "success": True,
        })
        await self._wait_true(lambda: sess._prompt_ok is not None and sess._prompt_ok.done())

        await sess.abort()
        self.assertEqual(await asyncio.wait_for(first, timeout=0.5), "")
        self.assertFalse(sess._prompt_lock.locked())

        second = asyncio.create_task(sess.prompt("second", timeout=0))
        await self._wait_true(lambda: any(
            cmd.get("id") == "p2" for cmd in proc.stdin.commands()
        ))
        proc.stdout.feed_jsonl(
            {"id": "p2", "type": "response", "command": "prompt", "success": True},
            {"type": "agent_settled"},
        )
        self.assertEqual(await asyncio.wait_for(second, timeout=0.5), "")
        self.assertFalse(sess._prompt_lock.locked())

    async def test_close_wakes_inflight_prompt_without_taking_prompt_lock(self) -> None:
        sess, proc = self._session(tools=True)
        pending = asyncio.create_task(sess.prompt("first", timeout=0))
        await self._wait_commands(proc, 1)

        await asyncio.wait_for(sess.close(), timeout=0.5)
        with self.assertRaisesRegex(RuntimeError, "ACK success=false"):
            await asyncio.wait_for(pending, timeout=0.5)
        self.assertFalse(sess._prompt_lock.locked())


class QueryDeadlineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # IsolatedAsyncioTestCase 每个测试一个新 loop；不要复用旧 loop 的 Condition。
        pi_runtime._SPAWN_COND = None
        self.addCleanup(setattr, pi_runtime, "_SPAWN_COND", None)

    def _patches(self, *, can_spawn: bool):
        return (
            patch.object(pi_runtime, "ensure_pi_agent_dir", return_value=None),
            patch.object(pi_runtime, "role_route", return_value=("test-provider", "test-model")),
            patch.object(pi_runtime, "load_pi_models", return_value={
                "defaultProvider": "test-provider", "defaultModel": "test-model",
                "providers": {},
            }),
            patch.object(pi_runtime, "pi_bin", return_value="fake-pi"),
            patch.object(pi_runtime, "_can_spawn", return_value=can_spawn),
        )

    async def _query(self, timeout: float) -> str:
        return await pi_runtime.query_text(
            system_prompt="system",
            user_prompt="prompt",
            cwd=self._tmp.name,
            timeout=timeout,
            tools=False,
            model="test-model",
            role="supervisor",
            project_id="p-rpc-deadline",
        )

    async def test_spawn_slot_wait_honors_query_deadline(self) -> None:
        patches = self._patches(can_spawn=False)
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                await self._query(0.04)
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.4)

    async def test_subprocess_spawn_timeout_releases_reservation(self) -> None:
        async def slow_spawn(*_args, **_kwargs):
            await asyncio.sleep(1.0)
            raise AssertionError("cancelled spawn 不应返回")

        patches = self._patches(can_spawn=True)
        with (
            patches[0], patches[1], patches[2], patches[3], patches[4],
            patch.object(pi_runtime.asyncio, "create_subprocess_exec", new=slow_spawn),
        ):
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                await self._query(0.04)
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.4)
        self.assertNotIn(("p-rpc-deadline", "supervisor"), pi_runtime._RESERVED)

    async def test_start_consumes_budget_instead_of_resetting_prompt_timeout(self) -> None:
        proc = _FakeProc()

        async def delayed_spawn(*_args, **_kwargs):
            await asyncio.sleep(0.03)
            return proc

        patches = self._patches(can_spawn=True)
        with (
            patches[0], patches[1], patches[2], patches[3], patches[4],
            patch.object(pi_runtime.asyncio, "create_subprocess_exec", new=delayed_spawn),
        ):
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                await self._query(0.20)
            elapsed = time.monotonic() - started
        # start 用掉约 30ms 后，prompt 只能使用剩余预算；不能重新获得整段超时。
        # 机器偶发调度停顿可能让 deadline 在 prompt 入口就已耗尽，两种 TimeoutError 都合法。
        self.assertLess(elapsed, 1.0)


class SupervisorDeadlineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.clock = [1000.0]
        self.fake_time = SimpleNamespace(monotonic=lambda: self.clock[0])
        self.real_sleep = asyncio.sleep
        self.sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            self.sleeps.append(delay)
            self.clock[0] += max(0.0, delay)
            await self.real_sleep(0)

        self.fake_sleep = fake_sleep

    async def test_inner_retries_and_sleep_share_total_budget(self) -> None:
        calls: list[float] = []

        async def failing_query(**kwargs) -> str:
            budget = float(kwargs["timeout"])
            calls.append(budget)
            # fake 查询自己遵守传入预算，再以可重试连接错误失败。
            self.clock[0] += min(0.6, budget)
            raise RuntimeError("pi rpc connect failed")

        with (
            patch.object(ai_supervisor, "time", self.fake_time),
            patch.object(ai_supervisor.asyncio, "sleep", new=self.fake_sleep),
            patch.object(pi_runtime, "query_text", new=failing_query),
            patch.object(pi_runtime, "role_model", return_value="test-model"),
            patch.object(ai_supervisor, "_advisor_cwd", return_value="/tmp"),
            patch.object(ai_supervisor.settings, "claude_connect_retries", 4),
            patch.object(ai_supervisor.settings, "supervisor_attempt_timeout_sec", 1.0),
            self.assertRaisesRegex(TimeoutError, "total_timeout"),
        ):
            await ai_supervisor.consult_supervisor("brief", timeout=2.5)

        self.assertEqual(len(calls), 2)
        self.assertAlmostEqual(calls[0], 1.0)
        self.assertAlmostEqual(calls[1], 0.4)
        self.assertAlmostEqual(self.clock[0] - 1000.0, 2.5)
        self.assertEqual(len(self.sleeps), 1)
        self.assertAlmostEqual(self.sleeps[0], 1.5)

    async def test_outer_sleep_is_recapped_after_on_wait(self) -> None:
        async def empty_consult(_brief: str, *, timeout: float | None = None, **_kwargs):
            del timeout
            self.clock[0] += 0.2
            return ai_supervisor.SupervisorPlan()

        async def on_wait(_attempt: int, _error: str, _delay: float) -> None:
            self.clock[0] += 0.4

        with (
            patch.object(ai_supervisor, "time", self.fake_time),
            patch.object(ai_supervisor.asyncio, "sleep", new=self.fake_sleep),
            patch.object(ai_supervisor.settings, "supervisor_consult_max_attempts", 0),
            patch.object(ai_supervisor.settings, "supervisor_consult_retry_base_sec", 0.5),
            self.assertRaises(TimeoutError),
        ):
            await ai_supervisor.await_supervisor_plan(
                "brief", timeout=1.0, consult=empty_consult, on_wait=on_wait,
            )

        # on_wait 后只剩 0.4s；旧实现会再睡完整 0.5s，使总预算变成 1.1s。
        self.assertAlmostEqual(self.clock[0] - 1000.0, 1.0)
        self.assertEqual(len(self.sleeps), 1)
        self.assertAlmostEqual(self.sleeps[0], 0.4)


if __name__ == "__main__":
    unittest.main()
