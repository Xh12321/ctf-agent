"""进程级记忆蒸馏队列回归：有界并发、最终快照合并、收尾不取消、shutdown drain。

对应修复：``_MemoryBackground`` 不再在每项目 finally 里 1 秒强杀 90 秒蒸馏，
而是把任务提交到进程级有界队列；项目收尾只短等检查点，最终蒸馏继续跑完。
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from . import loop as L


async def _reset_memory_state() -> None:
    """测试间清理：遗留队列 drain 掉，避免任务串场。"""
    for view in list(L._MEMORY_QUEUES.values()):
        await view.queue.drain(timeout=0)
    L._MEMORY_QUEUES.clear()


@pytest.mark.asyncio
async def test_loop_source_has_zero_replacement_characters():
    text = Path(L.__file__).read_text(encoding="utf-8")
    assert text.count("\ufffd") == 0
    # 8 行历史乱码（含两处运行时字符串）全部恢复为可读中文。
    assert "连续 {n} 轮无高质量进展" in text
    assert "保留图/正确旗/证据/否决事项" in text


@pytest.mark.asyncio
async def test_project_exit_wait_is_bounded_and_does_not_cancel_distill():
    pid = "p-mq-nocancel"
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()
    cancelled: list[str] = []

    async def record(**_job):
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled.append(pid)
            raise
        finished.set()

    with patch.object(L, "_record_memory_impl", new=record):
        try:
            await asyncio.wait_for(
                L._record_memory({"id": pid}, pid, True, 3, "final", "r-final"), 0.2,
            )
            await asyncio.wait_for(started.wait(), 0.2)
            before = time.monotonic()
            await asyncio.wait_for(
                L._finish_record_memory(pid, timeout=0.02), 0.3,
            )
            # 项目收尾只做短暂检查点等待，立刻返回。
            assert time.monotonic() - before < 0.3
            assert not cancelled, "项目结束不得取消后台最终蒸馏"
            assert pid not in L._MEMORY_QUEUES
            # 收尾返回后蒸馏仍在后台继续，直到真正跑完。
            release.set()
            await asyncio.wait_for(finished.wait(), 1.0)
            assert not cancelled
        finally:
            await _reset_memory_state()


@pytest.mark.asyncio
async def test_global_concurrency_is_bounded_by_queue_limit():
    queue = L._MemoryQueue(max_concurrency=2)
    active = 0
    max_active = 0
    done = 0

    async def record(**_job):
        nonlocal active, max_active, done
        active += 1
        max_active = max(max_active, active)
        try:
            await asyncio.sleep(0.03)
        finally:
            active -= 1
            done += 1

    with patch.object(L, "_record_memory_impl", new=record):
        with patch.object(L, "_MEMORY_QUEUE", queue):
            try:
                for i in range(6):
                    pid = f"p-mq-conc-{i}"
                    await L._record_memory({"id": pid}, pid, False, 1, "x", f"r-{i}")
                assert await queue.drain(timeout=5.0) is True
                assert done == 6
                assert max_active <= 2, f"全局并发超过上限: {max_active}"
                assert max_active == 2, f"未真正并行（max={max_active}）"
            finally:
                await _reset_memory_state()


@pytest.mark.asyncio
async def test_latest_snapshot_wins_and_intermediate_is_coalesced():
    pid = "p-mq-coalesce"
    calls: list[tuple[int, bool]] = []
    release_first = asyncio.Event()
    first_started = asyncio.Event()

    async def record(**job):
        calls.append((job["turn"], job["goal"]))
        if job["turn"] == 1:
            first_started.set()
            await release_first.wait()

    with patch.object(L, "_record_memory_impl", new=record):
        try:
            await L._record_memory({"id": pid}, pid, False, 1, "old", "r-old")
            await asyncio.wait_for(first_started.wait(), 0.3)
            await L._record_memory({"id": pid}, pid, False, 2, "superseded", "r-mid")
            await L._record_memory({"id": pid}, pid, True, 3, "final", "r-final")
            view = L._MEMORY_QUEUES[pid]
            assert view.queued == 1
            assert view._pending is not None and view._pending["turn"] == 3
            assert view.in_flight
            release_first.set()
            assert await view.queue.drain(timeout=5.0) is True
            # 中间 turn=2 被合并；最终 goal=True/turn=3 一定排到最后执行。
            assert calls == [(1, False), (3, True)]
        finally:
            await _reset_memory_state()


@pytest.mark.asyncio
async def test_process_shutdown_drain_waits_then_cancels_only_leftovers():
    events: list[dict] = []

    async def fake_emit(_pid, kind, payload=None, **_kwargs):
        events.append({"kind": kind, **dict(payload or {})})

    quick = asyncio.Event()
    slow_started = asyncio.Event()
    slow_cancelled = asyncio.Event()

    async def record(**job):
        if job["project_id"].endswith("-quick"):
            quick.set()
            return
        slow_started.set()
        try:
            await asyncio.sleep(90)
        except asyncio.CancelledError:
            slow_cancelled.set()
            raise

    queue = L._MemoryQueue(max_concurrency=1)
    with (
        patch.object(L, "_record_memory_impl", new=record),
        patch.object(L, "_MEMORY_QUEUE", queue),
        patch.object(L, "emit", new=fake_emit),
    ):
        try:
            await L._record_memory({}, "p-drain-quick", False, 1, "x", "r-q")
            await L._record_memory({}, "p-drain-slow", False, 1, "x", "r-s")
            # 快速项先跑完；慢项超时后由 drain 统一取消。
            assert await L.drain_memory_queue(timeout=0.05) is False
            assert quick.is_set() and slow_started.is_set()
            await asyncio.wait_for(slow_cancelled.wait(), 0.5)
            assert any(
                e["kind"] == "log" and e.get("level") == "warn"
                and "取消" in e.get("message", "")
                for e in events
            )
        finally:
            await _reset_memory_state()


@pytest.mark.asyncio
async def test_drain_with_budget_lets_pending_distill_finish():
    completed: list[str] = []
    release = asyncio.Event()

    async def record(**job):
        await release.wait()
        completed.append(job["project_id"])

    queue = L._MemoryQueue(max_concurrency=1)
    with (
        patch.object(L, "_record_memory_impl", new=record),
        patch.object(L, "_MEMORY_QUEUE", queue),
    ):
        try:
            await L._record_memory({}, "p-drain-ok", False, 1, "x", "r")
            release.set()
            assert await L.drain_memory_queue(timeout=2.0) is True
            assert completed == ["p-drain-ok"]
            assert queue.closed
        finally:
            await _reset_memory_state()


@pytest.mark.asyncio
async def test_race_and_plain_skip_evolve_before_any_request():
    from ..memory import evolve as E

    calls: list[dict] = []

    async def summarize(*_args, **_kwargs):
        return {"version": 1, "outcome": "won"}

    async def evolve(**kwargs):
        calls.append(kwargs)
        return {"distilled": True}

    with (
        patch.object(L.gstore, "get_graph", new=AsyncMock(return_value={"nodes": []})),
        patch.object(L.memory, "summarize_run", new=summarize),
        patch.object(E, "episode_qualifies_for_evolve", return_value=True),
        patch.object(E, "evolve_after_run", new=evolve),
        patch.object(L, "emit", new=AsyncMock()),
    ):
        # 显式配置跳过。
        await L._record_memory_impl(
            {"id": "p-skip", "config": {"skip_evolve": True}}, "p-skip", True, 3, "x", "r",
        )
        # 竞速平台 / plain 模式默认跳过。
        await L._record_memory_impl(
            {"id": "p-skip", "config": {"platform": "ai_race"}}, "p-skip", True, 3, "x", "r",
        )
        await L._record_memory_impl(
            {"id": "p-skip", "config": {"plain_agent_mode": True}}, "p-skip", True, 3, "x", "r",
        )
        assert calls == [], "跳过模式不得发出 evolve 请求（更不是发了再取消）"

        # 可配置：显式关闭跳过才真正请求。
        await L._record_memory_impl(
            {"id": "p-skip", "config": {"platform": "ai_race", "skip_evolve": False}},
            "p-skip", True, 3, "x", "r",
        )
        assert len(calls) == 1


@pytest.mark.asyncio
async def test_failed_distill_only_warns_and_queue_keeps_going():
    events: list[dict] = []

    async def fake_emit(_pid, kind, payload=None, **_kwargs):
        events.append({"kind": kind, **dict(payload or {})})

    async def boom(**_job):
        raise RuntimeError("distill exploded")

    queue = L._MemoryQueue(max_concurrency=1)
    with (
        patch.object(L, "_record_memory_impl", new=boom),
        patch.object(L, "_MEMORY_QUEUE", queue),
        patch.object(L, "emit", new=fake_emit),
    ):
        try:
            await L._record_memory({}, "p-boom", False, 1, "x", "r")
            assert await queue.drain(timeout=2.0) is True
            assert any(
                e["kind"] == "log" and e.get("level") == "warn"
                and "distill exploded" in e.get("message", "")
                for e in events
            )
        finally:
            await _reset_memory_state()


@pytest.mark.asyncio
async def test_record_memory_stays_nonblocking_without_ctf_sem():
    started = asyncio.Event()
    release = asyncio.Event()

    async def record(**_job):
        started.set()
        await release.wait()

    queue = L._MemoryQueue(max_concurrency=1)
    with (
        patch.object(L, "_record_memory_impl", new=record),
        patch.object(L, "_MEMORY_QUEUE", queue),
    ):
        try:
            before = time.monotonic()
            await L._record_memory({}, "p-nonblock", False, 1, "x", "r")
            assert time.monotonic() - before < 0.05
            await asyncio.wait_for(started.wait(), 0.3)
            # 队列与 ctf_sem 解耦：不引用、不 acquire 任何项目槽位。
            src = Path(L.__file__).read_text(encoding="utf-8")
            neg = src[src.index("class _MemoryQueue"):src.index("async def run_project_loop(")]
            assert "ctf_sem.acquire" not in neg and "ctf_sem(" not in neg
            assert "slot_sem.acquire" not in neg and "slot_sem(" not in neg
        finally:
            release.set()
            await _reset_memory_state()
