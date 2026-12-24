"""按遍累计预算：20/40/60、进程恢复、换遍幂等、最终遍与旧 DB 迁移。"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.hunt_clock import (  # noqa: E402
    has_pass_state,
    parse_hunt,
    snapshot_hunt,
)
from backend.ctfagent.project_status import (  # noqa: E402
    ctf_pass_hard_stop_sec,
    resolve_pass_state,
)
from backend.ctfagent.test_retry_fresh_angle import (  # noqa: E402
    _install_autopilot,
    _sub,
)


def _state(*, pass_n=1, pass_elapsed=0.0, exhausted=False, total=None, turn=3):
    return snapshot_hunt(
        turn=turn,
        elapsed_sec=pass_elapsed if total is None else total,
        reviewed_elapsed_sec=None,
        idle_sec=0,
        pass_n=pass_n,
        pass_elapsed_sec=pass_elapsed,
        pass_budget_exhausted=exhausted,
    )


def _project_with_hunt(hunt, **extra):
    sub = _sub()
    cfg = json.loads(sub["config"])
    cfg["hunt"] = hunt
    cfg.update(extra)
    if hunt.get("pass_budget_exhausted"):
        cfg["completion_reason"] = "runtime_cap"
    sub["config"] = json.dumps(cfg, ensure_ascii=False)
    return sub


def test_default_caps_are_20_40_60_and_total_120_without_step():
    from backend.ctfagent.config import settings

    assert ctf_pass_hard_stop_sec(1) == 1200
    assert ctf_pass_hard_stop_sec(2) == 2400
    assert ctf_pass_hard_stop_sec(3) == 3600
    assert ctf_pass_hard_stop_sec(4) == 0
    assert settings.runtime_hard_stop_pass_step_sec == 0
    assert sum(ctf_pass_hard_stop_sec(n) for n in (1, 2, 3)) == 120 * 60


def test_same_pass_restart_inherits_ten_minutes_and_total_time():
    cfg = {"hunt": _state(pass_elapsed=600, total=600)}
    resumed = resolve_pass_state(cfg, ended_real_attempts=0)
    hunt = resumed["hunt"]
    assert resumed["allowed"] and not resumed["advanced"]
    assert hunt["pass_n"] == 1
    assert hunt["pass_elapsed_sec"] == 600
    assert ctf_pass_hard_stop_sec(hunt["pass_n"]) - hunt["pass_elapsed_sec"] == 600
    assert hunt["elapsed_sec"] == 600
    # 新版状态优先于 ended attempts；旧 run 数不能把恢复中的第一遍抬成第二遍。
    assert resolve_pass_state(cfg, ended_real_attempts=9)["hunt"]["pass_n"] == 1
    assert parse_hunt({"hunt": hunt}) == hunt


def test_running_status_anchors_total_and_current_pass_without_reset():
    from backend.ctfagent.project_status import anchor_hunt_elapsed

    live = anchor_hunt_elapsed(
        {"elapsed_sec": 600, "pass_elapsed_sec": 600, "elapsed_as_of": 1000},
        running=True,
        now_ts=1600,
    )
    assert live["elapsed_sec"] == 1200
    assert live["pass_elapsed_sec"] == 1200
    parked = anchor_hunt_elapsed(live, running=False, now_ts=2000)
    assert parked["elapsed_sec"] == 1200
    assert parked["pass_elapsed_sec"] == 1200


def test_exhausted_first_pass_advances_once_to_forty_minutes():
    cfg = {"hunt": _state(pass_elapsed=1200, exhausted=True, total=1200)}
    second = resolve_pass_state(cfg, completion_reason="runtime_cap")
    assert second["advanced"] and second["allowed"]
    assert second["hunt"]["pass_n"] == 2
    assert second["hunt"]["pass_elapsed_sec"] == 0
    assert second["hunt"]["pass_budget_exhausted"] is False
    assert second["hunt"]["elapsed_sec"] == 1200
    assert ctf_pass_hard_stop_sec(second["hunt"]["pass_n"]) == 2400

    # 下一次故障恢复不能再推进一次，更不能启动即停后重排成第三遍。
    resumed = resolve_pass_state(
        {"hunt": second["hunt"]}, completion_reason="runtime_cap", ended_real_attempts=1,
    )
    assert not resumed["advanced"] and resumed["allowed"]
    assert resumed["hunt"]["pass_n"] == 2
    assert resumed["hunt"]["pass_elapsed_sec"] == 0


def test_second_pass_exhaustion_automatically_enters_exactly_one_final_third():
    cfg = {"hunt": _state(pass_n=2, pass_elapsed=2400, exhausted=True, total=3600)}
    third = resolve_pass_state(cfg, completion_reason="runtime_cap")
    assert third["advanced"] and third["allowed"]
    assert third["targeted_retry"] is False
    assert third["hunt"]["pass_n"] == 3
    assert third["hunt"]["pass_elapsed_sec"] == 0
    assert third["hunt"]["pass_budget_exhausted"] is False
    assert third["hunt"]["elapsed_sec"] == 3600
    assert ctf_pass_hard_stop_sec(3) == 3600

    # 旧 runtime_cap 仍残留也不能连跳；只有第三遍自己真正耗尽后才拒绝第四遍。
    resumed = resolve_pass_state({"hunt": third["hunt"]}, completion_reason="runtime_cap")
    assert resumed["allowed"] and not resumed["advanced"]
    assert resumed["hunt"]["pass_n"] == 3
    third["hunt"]["pass_elapsed_sec"] = 3600
    third["hunt"]["pass_budget_exhausted"] = True
    fourth = resolve_pass_state({"hunt": third["hunt"], "targeted_retry": True})
    assert not fourth["allowed"]
    assert fourth["block_reason"] == "pass_budget_exhausted"
    assert fourth["hunt"]["pass_n"] == 3


def test_new_pass_state_survives_legacy_hunt_reset_reasons():
    from backend.ctfagent.project_status import pass_state_overrides_hunt_reset

    cfg = {"hunt": _state(pass_n=2, pass_elapsed=600, total=1800)}
    plan = resolve_pass_state(cfg, completion_reason="graph_idle")
    assert plan["hunt"]["pass_n"] == 2
    assert plan["hunt"]["pass_elapsed_sec"] == 600
    assert plan["hunt"]["elapsed_sec"] == 1800
    assert pass_state_overrides_hunt_reset(
        plan, hard_restart=False, completion_reason="graph_idle",
    )
    assert not pass_state_overrides_hunt_reset(
        plan, hard_restart=True, completion_reason="graph_idle",
    )
    legacy = resolve_pass_state(
        {"hunt": {"turn": 2, "elapsed_sec": 100}}, completion_reason="graph_idle",
    )
    assert not pass_state_overrides_hunt_reset(
        legacy, hard_restart=False, completion_reason="graph_idle",
    )


def test_legacy_db_fallback_and_runtime_cap_migration_do_not_loop_third_pass():
    old = {"hunt": {"turn": 4, "elapsed_sec": 600, "idle_sec": 0}}
    assert not has_pass_state(old)
    resumed = resolve_pass_state(old, ended_real_attempts=0)
    assert resumed["legacy"] and resumed["hunt"]["pass_n"] == 1
    assert resumed["hunt"]["pass_elapsed_sec"] == 600

    second = resolve_pass_state(old, ended_real_attempts=1, completion_reason="runtime_cap")
    assert second["legacy"] and second["advanced"]
    assert second["hunt"]["pass_n"] == 2
    assert second["hunt"]["pass_elapsed_sec"] == 0

    third = resolve_pass_state(old, ended_real_attempts=2, completion_reason="runtime_cap")
    assert third["legacy"] and third["allowed"]
    assert third["hunt"]["pass_n"] == 3
    fourth = resolve_pass_state(old, ended_real_attempts=3, completion_reason="runtime_cap")
    assert fourth["legacy"] and not fourth["allowed"]
    assert fourth["hunt"]["pass_n"] == 4
    # 即使旧短预算没达到 real-attempt 最小时长，也从第一遍迁移到第二遍。
    short_old = resolve_pass_state(old, ended_real_attempts=0, completion_reason="runtime_cap")
    assert short_old["hunt"]["pass_n"] == 2


def test_autopilot_new_state_arms_second_pass_fresh_even_without_real_attempt(monkeypatch):
    sub = _project_with_hunt(_state(pass_elapsed=1200, exhausted=True, total=1200))
    bm, manager, writes = _install_autopilot(monkeypatch, sub, attempts=0)
    result = asyncio.run(bm.autopilot_tick("parent"))
    assert manager.started == [sub["id"]]
    assert result["started"] == 1
    assert json.loads(sub["config"])["retry_fresh_angle_pending"] == 2
    assert any(cfg.get("retry_fresh_angle_pending") == 2 for _pid, cfg in writes)


def test_autopilot_second_pass_exhaustion_starts_third_without_targeted_retry(monkeypatch):
    exhausted = _state(pass_n=2, pass_elapsed=2400, exhausted=True, total=3600)
    third = _project_with_hunt(exhausted)
    bm, manager, _ = _install_autopilot(monkeypatch, third, attempts=0)
    result = asyncio.run(bm.autopilot_tick("parent"))
    assert manager.started == [third["id"]] and result["started"] == 1
    assert json.loads(third["config"])["retry_fresh_angle_pending"] == 3


def test_loop_blocks_fourth_pass_before_creating_run(monkeypatch):
    from types import SimpleNamespace
    from backend.ctfagent.engine import loop as engine

    hunt = _state(pass_n=3, pass_elapsed=3600, exhausted=True, total=7200)
    project = {
        "id": "p-pass-gate", "target": "", "status": "idle",
        "config": {"objective": "flag", "hunt": hunt, "completion_reason": "runtime_cap"},
    }
    handle = SimpleNamespace(hard_restart=False, status="starting")

    class Manager:
        def get(self, _pid):
            return handle

        def _drop_handle(self, _pid, got):
            assert got is handle

    async def get_project(_pid):
        return project

    async def update_status(_pid, _status):
        return None

    logs = []

    async def emit(_pid, kind, payload, **_kwargs):
        logs.append((kind, payload))

    async def no_real_attempts(_pid):
        return 3

    async def forbidden_create(_pid):
        raise AssertionError("第四遍不得创建 run")

    monkeypatch.setattr(engine, "get_project", get_project)
    monkeypatch.setattr(engine, "update_status", update_status)
    monkeypatch.setattr(engine, "emit", emit)
    monkeypatch.setattr(engine, "_ended_real_attempts", no_real_attempts)
    monkeypatch.setattr(engine, "_create_run", forbidden_create)
    asyncio.run(engine.run_project_loop(Manager(), project["id"]))
    assert handle.status == "done"
    assert any("绝不自动第四遍" in str(payload) for kind, payload in logs if kind == "log")


def test_short_session_launch_cap_still_blocks_loop_with_new_state(monkeypatch):
    sub = _project_with_hunt(_state(pass_elapsed=10, total=10))
    cfg = json.loads(sub["config"])
    cfg["benchmark"]["attempts"] = 12
    sub["config"] = json.dumps(cfg)
    bm, manager, _ = _install_autopilot(monkeypatch, sub, attempts=0)
    result = asyncio.run(bm.autopilot_tick("parent"))
    assert manager.started == [] and result["started"] == 0
