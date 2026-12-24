"""交互式终端自适应等待回归。"""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.interactive import InteractiveSession  # noqa: E402


def test_fast_command_returns_after_idle_not_fixed_400ms(tmp_path):
    async def scenario():
        sess = InteractiveSession(
            "fast",
            "python3 -u -c 'import sys; print(\"ready\", flush=True); sys.stdin.readline()'",
            cwd=str(tmp_path),
        )
        await sess.start()
        try:
            started = time.monotonic()
            out, offset = await sess.wait_output(idle_settle_ms=60, max_wait_ms=1500)
            elapsed = time.monotonic() - started
            assert "ready" in out
            assert offset == sess.consumed == sess.total_written
            assert elapsed < 0.35, f"仍在固定长等待：{elapsed:.3f}s"
        finally:
            await sess.close()

    asyncio.run(scenario())


def test_slow_initial_output_is_waited_for(tmp_path):
    async def scenario():
        sess = InteractiveSession(
            "slow",
            "python3 -u -c 'import sys,time; time.sleep(0.25); "
            "print(\"slow-ready\", flush=True); sys.stdin.readline()'",
            cwd=str(tmp_path),
        )
        await sess.start()
        try:
            started = time.monotonic()
            out, _ = await sess.wait_output(idle_settle_ms=60, max_wait_ms=1500)
            elapsed = time.monotonic() - started
            assert "slow-ready" in out
            assert elapsed >= 0.20, f"慢输出到达前过早返回：{elapsed:.3f}s"
        finally:
            await sess.close()

    asyncio.run(scenario())


def test_regex_matches_across_chunks_and_returns_immediately():
    async def scenario():
        sess = InteractiveSession("chunks", "unused")
        waiter = asyncio.create_task(sess.wait_output(
            expect_regex=r"TOKEN-\d{2}", idle_settle_ms=1000, max_wait_ms=1500,
        ))
        await asyncio.sleep(0)
        sess._append_output("prefix TOKEN-")
        await asyncio.sleep(0.03)
        assert not waiter.done()
        sess._append_output("42 suffix")
        out, offset = await asyncio.wait_for(waiter, timeout=0.3)
        assert out == "prefix TOKEN-42 suffix"
        assert offset == len(out)

    asyncio.run(scenario())


def test_timeout_is_bounded_and_event_loop_keeps_running():
    async def scenario():
        sess = InteractiveSession("timeout", "unused")
        ticks = 0

        async def tick():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.005)
                ticks += 1

        ticker = asyncio.create_task(tick())
        started = time.monotonic()
        try:
            out, offset = await sess.wait_output(idle_settle_ms=10, max_wait_ms=60)
        finally:
            ticker.cancel()
            await asyncio.gather(ticker, return_exceptions=True)
        elapsed = time.monotonic() - started
        assert (out, offset) == ("", 0)
        assert 0.045 <= elapsed < 0.4
        assert ticks >= 3, "等待期间事件循环被阻塞"

    asyncio.run(scenario())


def test_process_exit_wakes_waiter_before_max_wait(tmp_path):
    async def scenario():
        sess = InteractiveSession(
            "exit", "python3 -c 'import time; time.sleep(0.15)'", cwd=str(tmp_path),
        )
        await sess.start()
        try:
            started = time.monotonic()
            out, offset = await asyncio.wait_for(
                sess.wait_output(idle_settle_ms=100, max_wait_ms=5000), timeout=1.5,
            )
            assert time.monotonic() - started < 1.0
            assert (out, offset) == ("", 0)
            assert sess.exited
        finally:
            await sess.close()

    asyncio.run(scenario())


def test_wait_output_preserves_global_offsets_after_one_megabyte():
    async def scenario():
        sess = InteractiveSession("large", "unused")
        sess._append_output("a" * 600_000)
        sess._append_output("b" * 600_000)
        sess._append_output("c" * 100 + "END")
        assert sess.base_offset == 200_103
        assert sess.total_written == 1_200_103
        assert sess.buf_len == 1_000_000

        out, offset = await sess.wait_output(expect_regex="END", max_wait_ms=1000)
        assert len(out) == 6000
        assert offset == sess.base_offset + len(out)
        tail, tail_offset = sess.read(since=sess.total_written - 3, limit=200)
        assert (tail, tail_offset) == ("END", sess.total_written)
        # 被淘汰的旧偏移仍钳到 base_offset，不会把局部下标误当全局下标。
        head, head_offset = sess.read(since=0, limit=200)
        assert head == sess._joined()[:200]
        assert head_offset == sess.base_offset + 200

    asyncio.run(scenario())


def test_cancellation_removes_waiter_without_canceling_session_reader():
    async def scenario():
        sess = InteractiveSession("cancel", "unused")
        waiter = asyncio.create_task(sess.wait_output(max_wait_ms=5000))
        await asyncio.sleep(0)
        assert len(sess._output_waiters) == 1
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert not sess._output_waiters

    asyncio.run(scenario())


@pytest.mark.parametrize("kwargs", [
    {"expect_regex": None},
    {"expect_regex": "x" * 513},
    {"expect_regex": "["},
    {"idle_settle_ms": -1},
    {"idle_settle_ms": 1001},
    {"idle_settle_ms": True},
    {"idle_settle_ms": 1.5},
    {"max_wait_ms": -1},
    {"max_wait_ms": 5001},
    {"max_wait_ms": True},
    {"max_wait_ms": None},
    {"max_wait_ms": float("inf")},
])
def test_wait_output_rejects_invalid_or_unbounded_parameters(kwargs):
    async def scenario():
        sess = InteractiveSession("validation", "unused")
        with pytest.raises(ValueError):
            await sess.wait_output(**kwargs)

    asyncio.run(scenario())


def test_zero_max_wait_is_a_nonblocking_poll():
    async def scenario():
        sess = InteractiveSession("poll", "unused")
        sess._append_output("ready")
        started = time.monotonic()
        out, offset = await sess.wait_output(expect_regex="missing", max_wait_ms=0)
        assert (out, offset) == ("ready", 5)
        assert time.monotonic() - started < 0.1

    asyncio.run(scenario())
