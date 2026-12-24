"""20/40/60 之外的环境完整性收口、路线保留与资源失败回归。"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.project_status import (  # noqa: E402
    ENVIRONMENT_BLOCKED_REASON,
    environment_closure_decision,
    final_project_status,
)
from backend.ctfagent.test_retry_fresh_angle import _install_autopilot, _sub  # noqa: E402


def _events(kind="dns_or_alias_mismatch"):
    return [
        {"payload": {
            "kind": kind, "evidence_key": kind + ":one", "evidence": "first raw failure",
            "independent_evidence": 1, "stop_recommended": False,
        }},
        {"payload": {
            "kind": kind, "evidence_key": kind + ":two", "evidence": "second raw failure",
            "independent_evidence": 2, "stop_recommended": True,
        }},
    ]


def _two_host_graph():
    return {
        "nodes": [
            {"key": "target:10.0.0.10", "type": "target", "host": "10.0.0.10"},
            {"key": "target:10.0.0.20", "type": "target", "host": "10.0.0.20"},
            {"key": "svc:http@10.0.0.10", "type": "service", "host": "10.0.0.10"},
            {"key": "svc:http@10.0.0.20", "type": "service", "host": "10.0.0.20"},
        ],
        "edges": [], "findings": [],
    }


def _intent(iid, host):
    return {
        "id": iid, "host": host, "status": "open", "from_keys": [f"svc:http@{host}"],
        "description": f"verify independent route on {host}", "strategy_key": f"svc:http@{host}::verify",
    }


def test_environment_stop_requires_two_real_keys_not_a_counter_or_mixed_kinds():
    one = [{"payload": {
        "kind": "database_init_failed", "evidence_key": "db:only",
        "independent_evidence": 99, "stop_recommended": True,
    }}]
    assert environment_closure_decision(one)["action"] == "continue"
    mixed = [
        {"payload": {"kind": "database_init_failed", "evidence_key": "db:one"}},
        {"payload": {
            "kind": "missing_dependency", "evidence_key": "dep:one",
            "stop_recommended": True,
        }},
    ]
    assert environment_closure_decision(mixed)["action"] == "continue"
    decision = environment_closure_decision(_events())
    assert decision["action"] == ENVIRONMENT_BLOCKED_REASON
    assert decision["independent_evidence"] == 2


def test_environment_blocked_is_stopped_non_success_even_if_goal_bit_is_stale():
    from backend.ctfagent.engine.loop import _completion_state

    agent = SimpleNamespace(ctx=SimpleNamespace(
        goal_reached=True, wrong_flag_cap_hit=False, stop_reason="",
    ))
    completion = _completion_state(
        agent, goal=True, exhausted=False, pause_reason=ENVIRONMENT_BLOCKED_REASON,
    )
    assert completion == {
        "goal": False, "pause_reason": "environment_blocked",
        "project_status": "error", "run_status": "stopped",
    }
    assert final_project_status(goal=True, pause_reason="environment_blocked") == "error"


def test_close_environment_blocked_run_persists_stopped_goal_zero(monkeypatch):
    from backend.ctfagent.engine import loop

    runs = []
    statuses = []

    async def finish(rid, status, goal, turns, summary):
        runs.append((rid, status, goal, turns, summary))

    async def update_status(pid, status):
        statuses.append((pid, status))

    monkeypatch.setattr(loop, "_finish_run", finish)
    monkeypatch.setattr(loop, "update_status", update_status)
    asyncio.run(loop._close_environment_blocked_run(
        project_id="p-env-close", rid="run-env-close", turn=7, summary="two independent failures",
    ))
    assert runs == [(
        "run-env-close", "stopped", False, 7, "two independent failures",
    )]
    assert statuses == [("p-env-close", "error")]


def test_other_actionable_host_only_blocks_current_route_not_whole_problem():
    graph = _two_host_graph()
    intents = [_intent("bad-route", "10.0.0.10"), _intent("good-route", "10.0.0.20")]
    decision = environment_closure_decision(
        _events(), graph=graph, intents=intents, current_host="10.0.0.10",
    )
    assert decision["action"] == "route_blocked"
    assert decision["alternate_hosts"] == ["10.0.0.20"]
    # 仅仅存在第二个 target、但没有该主机的开放 Intent，不算仍可推进。
    assert environment_closure_decision(
        _events(), graph=graph, intents=[_intent("bad-route", "10.0.0.10")],
        current_host="10.0.0.10",
    )["action"] == ENVIRONMENT_BLOCKED_REASON


def test_route_steering_defers_only_bad_host_and_keeps_alternate_work(monkeypatch):
    from backend.ctfagent.engine import loop

    graph = _two_host_graph()
    intents = [_intent("bad-route", "10.0.0.10"), _intent("good-route", "10.0.0.20")]
    decision = environment_closure_decision(
        _events(), graph=graph, intents=intents, current_host="10.0.0.10",
    )
    deferred = []
    logs = []

    async def set_status(pid, iid, status, **kwargs):
        deferred.append((pid, iid, status))

    async def emit(pid, kind, payload, **kwargs):
        logs.append((pid, kind, payload))

    monkeypatch.setattr(loop.gstore, "set_intent_status", set_status)
    monkeypatch.setattr(loop, "emit", emit)
    supervisor = SimpleNamespace(pending_steer="")
    asyncio.run(loop._steer_away_from_environment_route(
        project_id="p-env", rid="run-env", decision=decision,
        intents=intents, graph=graph, supervisor=supervisor,
    ))
    assert deferred == [("p-env", "bad-route", "deferred")]
    assert "10.0.0.20" in supervisor.pending_steer
    assert not any(p.get("goal_reached") for _pid, _kind, p in logs)


def test_autopilot_never_reschedules_environment_blocked(monkeypatch):
    from backend.ctfagent import retry

    sub = _sub(environment_blocked=True, completion_reason="environment_blocked", autopilot=False)
    bm, manager, _ = _install_autopilot(monkeypatch, sub, attempts=1)
    result = asyncio.run(bm.autopilot_tick("parent"))
    assert manager.started == [] and result["started"] == 0
    assert bm.autopilot_block_reason(sub) == "environment_blocked"
    assert not retry.should_fresh_angle_retry(
        json.loads(sub["config"]), 3, completion_reason="environment_blocked",
    )


def test_persist_environment_block_does_not_close_parent_or_siblings(monkeypatch):
    from backend.ctfagent.engine import loop

    project = {"id": "p-env", "parent_id": "parent", "config": {"objective": "flag"}}
    writes = []

    async def get_project(pid):
        assert pid == "p-env"
        return project

    async def update_config(pid, cfg):
        writes.append((pid, cfg))

    async def forbidden_parent_close(*args, **kwargs):
        raise AssertionError("环境路线阻塞不得连坐父任务/兄弟题")

    monkeypatch.setattr(loop, "get_project", get_project)
    monkeypatch.setattr(loop, "update_config", update_config)
    decision = environment_closure_decision(_events())
    decision["host"] = "10.0.0.10"
    asyncio.run(loop._persist_environment_blocked("p-env", decision))
    assert writes[0][0] == "p-env"
    cfg = writes[0][1]
    assert cfg["environment_blocked"] is True
    assert cfg["completion_reason"] == "environment_blocked"
    assert cfg["autopilot"] is False
    assert cfg["environment_block"]["independent_evidence"] == 2
    assert "env_closed" not in cfg


def test_platform_resource_failures_need_count_and_evidence_then_block(monkeypatch):
    from backend.ctfagent import benchmark as bm
    from backend.ctfagent import projects

    writes = []

    async def update_config(pid, cfg):
        writes.append((pid, dict(cfg)))

    monkeypatch.setattr(projects, "update_config", update_config)
    monkeypatch.setattr(bm.settings, "benchmark_resource_block_threshold", 3)
    sub = {"id": "p-resource-final", "parent_id": "parent", "config": {}}
    for expected in (1, 2, 3):
        asyncio.run(bm._mark_resource_unavailable(
            sub, evidence=f"resource_unavailable: worker capacity evidence {expected}",
        ))
        sub["config"] = writes[-1][1]
        assert sub["config"]["resource_failures"] == expected
        if expected < 3:
            assert not sub["config"].get("environment_blocked")
    cfg = sub["config"]
    assert cfg["environment_blocked"] is True
    assert cfg["completion_reason"] == "environment_blocked"
    assert cfg["completion_reason"] != "goal_reached"
    assert cfg["autopilot"] is False
    assert cfg["environment_block"]["failures"] == 3
    assert len(cfg["environment_block"]["evidence_keys"]) == 3
    assert bm.autopilot_block_reason(sub) == "environment_blocked"
    assert "env_closed" not in cfg


def test_platform_resource_environment_event_uses_same_two_key_gate():
    decision = environment_closure_decision(_events("platform_resource_unavailable"))
    assert decision["action"] == "environment_blocked"
    assert decision["kind"] == "platform_resource_unavailable"
