from __future__ import annotations

import asyncio

from backend.ctfagent import benchmark as bm
from backend.ctfagent import projects


def test_resource_failure_counts_as_coverage_not_real_attempt():
    cfg = {"benchmark": {"attempts": 0}, "resource_failures": 1}
    assert bm.coverage_attempt_count(cfg) == 1
    assert bm.include_in_autopilot(
        attempts=bm.coverage_attempt_count(cfg), correct_flags=0,
        any_fresh=False, second_pass=True,
    )
    assert not bm.include_in_autopilot(
        attempts=bm.coverage_attempt_count(cfg), correct_flags=0,
        any_fresh=True, second_pass=True,
    )


def test_resource_retry_window_blocks_only_until_deadline():
    future = bm.now() + 120
    assert not bm.resource_retry_allowed({"resource_next_retry_at": future})
    assert bm.resource_retry_allowed({"resource_next_retry_at": future - 121})
    assert bm.resource_retry_allowed({})


def test_resource_failures_backoff_and_success_clear(monkeypatch):
    writes = []

    async def update_config(pid, cfg):
        writes.append((pid, dict(cfg)))

    monkeypatch.setattr(projects, "update_config", update_config)
    monkeypatch.setattr(bm.settings, "benchmark_resource_retry_backoff_sec", 2)
    sub = {"id": "p-resource", "config": {}}
    asyncio.run(bm._mark_resource_unavailable(sub))
    first = writes[-1][1]
    assert first["resource_failures"] == 1
    assert 1 <= first["resource_next_retry_at"] - bm.now() <= 3
    sub["config"] = first
    asyncio.run(bm._mark_resource_unavailable(sub))
    second = writes[-1][1]
    assert second["resource_failures"] == 2
    assert 3 <= second["resource_next_retry_at"] - bm.now() <= 5
    sub["config"] = second
    asyncio.run(bm._clear_resource_backoff(sub))
    cleared = writes[-1][1]
    assert "resource_next_retry_at" not in cleared
    assert "resource_failures" not in cleared
