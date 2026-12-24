"""失败分类与 pass2+ fresh-angle 的真实行为回归。"""
from __future__ import annotations

import asyncio
import copy
import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import retry


def _run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize(
    ("summary", "reason", "status", "expected"),
    [
        ("指纹 mismatch：错误假设了目标服务", "wrong_assumption", "error", retry.RECOGNITION_ERROR),
        ("run_cmd 返回 non-zero exit，命令执行失败", "exec_failed", "error", retry.EXECUTION_ERROR),
        ("没有工具调用却声称看到响应，属于自造观测且无证据", "observation_error", "error", retry.OBSERVATION_ERROR),
        ("旧会话状态不一致，旧回合 cleanup failed", "turn_cleanup_failed", "stopped", retry.STATE_ERROR),
        ("sqlmap: command not found，需要补工具", "missing_tool", "error", retry.CAPABILITY_MISSING),
        ("达到单题时间预算，让出并发槽", "runtime_cap", "idle", retry.BUDGET_EXHAUSTED),
    ],
)
def test_classify_failure_six_classes(summary, reason, status, expected):
    assert retry.classify_failure(summary, reason, status) == expected


def test_fresh_frontier_order_dedupe_limit_and_negative_fact_preservation():
    now = time.time()
    items = [
        {"id": "high", "description": "登录接口 SQL 注入", "status": "open",
         "attempt_count": 0, "from_keys": ["vuln:login"], "updated_at": now},
        # 同 id 重复不能再次进入前沿。
        {"id": "high", "description": "登录接口 SQL 注入", "status": "open",
         "attempt_count": 0, "from_keys": ["vuln:login"], "updated_at": now},
        {"id": "other", "description": "读取备份文件", "status": "open",
         "attempt_count": 0, "from_keys": ["svc:80"], "updated_at": now},
        {"id": "stale", "description": "全端口扫描", "status": "open",
         "attempt_count": 4, "from_keys": ["svc:80"], "updated_at": now - 7200},
        {"id": "negative", "description": "SSRF 旧路径已否证", "status": "disproved",
         "attempt_count": 2, "failure_fingerprint": "no-error", "updated_at": now},
        {"id": "positive", "description": "备份读取已验证", "status": "verified",
         "attempt_count": 1, "updated_at": now},
    ]
    before = copy.deepcopy(items)
    out = retry.fresh_angle_frontier(items, limit=3)
    assert len(out) == 3
    assert len({row["id"] for row in out}) == 3
    assert out[0]["id"] == "high"
    assert [row["id"] for row in out].index("stale") == 2
    assert out[-1]["_fresh_angle_stale"] is True
    assert "陈旧重试降权" in out[-1]["_why"]
    # 终态事实不作为执行候选，但原输入（尤其否定证据）原样保留。
    assert items == before
    assert items[4]["status"] == "disproved"
    assert items[4]["failure_fingerprint"] == "no-error"
    assert retry.fresh_angle_frontier(items, limit=0) == []


def test_stale_failure_with_new_evidence_is_not_extra_demoted():
    old = time.time() - 7200
    rows = [
        {"id": "evidence", "description": "登录接口 SQL 注入", "status": "open",
         "attempt_count": 3, "from_keys": ["vuln:new"], "updated_at": old,
         "evidence_fingerprint": "new-error", "failure_fingerprint": "old-error"},
        {"id": "stale", "description": "登录接口 SQL 注入", "status": "open",
         "attempt_count": 3, "from_keys": ["vuln:new"], "updated_at": old},
    ]
    out = retry.fresh_angle_frontier(rows, limit=2)
    assert out[0]["id"] == "evidence"
    assert out[0]["_fresh_angle_stale"] is False
    assert out[1]["_fresh_angle_stale"] is True


def test_pass2_cleans_transients_and_builds_real_lead_instruction():
    from backend.ctfagent.engine.loop import _build_instruction
    from backend.ctfagent.engine.supervise import LoopSupervisor

    supervisor = LoopSupervisor(project_id="p-retry", run_id="run-new")
    supervisor.pending_steer = "old pending"
    supervisor.active_steer = "old active"
    supervisor.binding = object()
    supervisor.assigned_intent_ids = ["old-intent"]
    supervisor.banned_strategies = ["old-ban"]

    note, kind = retry.prepare_fresh_angle(
        {}, 2, status="error", summary="工具不存在，无法解码该格式",
        completion_reason="capability_missing", supervisor=supervisor,
    )
    assert kind == retry.CAPABILITY_MISSING
    assert "fresh-angle" in note
    assert "补" in note and "工具" in note
    assert "不强制升级模型" in note
    assert supervisor.pending_steer is None
    assert supervisor.active_steer is None
    assert supervisor.binding is None
    assert supervisor.assigned_intent_ids == []
    assert supervisor.banned_strategies == []

    frontier = [{"id": "new-angle", "description": "验证新的解码路径", "status": "open",
                 "attempt_count": 0, "strategy_key": "new::decode"}]
    prompt = _build_instruction(
        1, "127.0.0.1:80", {"nodes": [], "edges": [], "findings": []},
        frontier, note, "flag", assigned=frontier,
    )
    assert "fresh-angle" in prompt
    assert "new-angle" in prompt
    assert "old pending" not in prompt
    assert "old active" not in prompt


def test_state_budget_and_completed_semantics():
    state_note, _ = retry.prepare_fresh_angle(
        {}, 2, status="stopped", completion_reason="turn_cleanup_failed",
    )
    assert "replay" in state_note and "handoff" in state_note
    budget_note, _ = retry.prepare_fresh_angle({}, 2, completion_reason="turn_cap")
    assert "既有轮换" in budget_note
    assert retry.prepare_fresh_angle({}, 1, status="error") == ("", "")
    assert retry.prepare_fresh_angle({}, 2, status="completed") == ("", "")
    assert retry.prepare_fresh_angle({}, 2, completion_reason="goal_reached") == ("", "")
    assert retry.prepare_fresh_angle({"retry_fresh_angle": False}, 2) == ("", "")


class _FakeManager:
    def __init__(self):
        self.started = []
        self.running_ids = set()

    def is_running(self, pid):
        return pid in self.running_ids

    def is_queued(self, pid):
        return False

    def start(self, pid, *, hard_restart=False):
        assert hard_restart is False
        self.started.append(pid)


def _sub(pid="p-retry", **config):
    cfg = {"benchmark": {"unique_code": "retry-1"}, "flag_count": 1, **config}
    return {"id": pid, "kind": "single", "parent_id": "parent", "status": "idle",
            "config": json.dumps(cfg, ensure_ascii=False)}


def _install_autopilot(monkeypatch, sub, *, attempts=1, completed=False):
    from backend.ctfagent import benchmark as bm
    from backend.ctfagent import projects
    from backend.ctfagent.engine import scheduler

    parent = {"id": "parent", "kind": "benchmark", "status": "idle",
              "config": {"autopilot": True, "challenges": []}}
    manager = _FakeManager()
    writes = []

    async def get_project(pid):
        return parent if pid == "parent" else sub if pid == sub["id"] else None

    async def update_status(pid, status):
        return None

    async def update_config(pid, cfg):
        writes.append((pid, copy.deepcopy(cfg)))

    async def ensure_alive():
        return False

    async def fetchall(sql, params=()):
        assert "FROM projects" in sql
        return [sub]

    async def orphans(pid):
        return {"closed": 0}

    async def completed_ids(items):
        return {sub["id"]} if completed else set()

    async def progress(items):
        return {sub["id"]: 0}

    async def real_attempts(ids, **kwargs):
        return {pid: attempts for pid in ids}

    monkeypatch.setattr(scheduler, "manager", manager)
    monkeypatch.setattr(projects, "get_project", get_project)
    monkeypatch.setattr(projects, "update_status", update_status)
    monkeypatch.setattr(projects, "update_config", update_config)
    monkeypatch.setattr(bm.db, "ensure_alive", ensure_alive)
    monkeypatch.setattr(bm.db, "fetchall", fetchall)
    monkeypatch.setattr(bm, "reconcile_orphan_containers", orphans)
    monkeypatch.setattr(bm, "_completed_sub_ids", completed_ids)
    monkeypatch.setattr(bm, "_flag_progress_map", progress)
    monkeypatch.setattr(bm, "real_attempt_counts", real_attempts)
    return bm, manager, writes


def test_launch_attempt_cap_rejects_short_session_retry_loop():
    from backend.ctfagent import benchmark as bm

    assert bm.launch_attempt_allowed(0)
    assert bm.launch_attempt_allowed(11)
    assert not bm.launch_attempt_allowed(12)
    assert not bm.launch_attempt_allowed(27)


def test_autopilot_short_session_loop_is_blocked_by_launch_cap(monkeypatch):
    sub = _sub()
    cfg = json.loads(sub["config"])
    cfg["benchmark"]["attempts"] = 12
    sub["config"] = json.dumps(cfg)
    bm, manager, _writes = _install_autopilot(monkeypatch, sub, attempts=0)
    result = _run(bm.autopilot_tick("parent"))
    assert manager.started == []
    assert result["started"] == 0


def test_autopilot_resource_backoff_skips_without_creating_run(monkeypatch):
    import time
    sub = _sub()
    cfg = json.loads(sub["config"])
    cfg["resource_next_retry_at"] = time.time() + 120
    sub["config"] = json.dumps(cfg)
    bm, manager, _writes = _install_autopilot(monkeypatch, sub, attempts=0)
    result = _run(bm.autopilot_tick("parent"))
    assert manager.started == []
    assert result["started"] == 0


def test_autopilot_second_pass_arms_real_fresh_path(monkeypatch):
    sub = _sub()
    bm, manager, writes = _install_autopilot(monkeypatch, sub, attempts=1)
    result = _run(bm.autopilot_tick("parent"))
    assert manager.started == [sub["id"]]
    assert result["started"] == 1
    assert json.loads(sub["config"])["retry_fresh_angle_pending"] == 2
    assert any(pid == sub["id"] and cfg.get("retry_fresh_angle_pending") == 2
               for pid, cfg in writes)


def test_autopilot_completed_never_enters_fresh(monkeypatch):
    sub = _sub()
    bm, manager, _ = _install_autopilot(monkeypatch, sub, attempts=1, completed=True)

    async def forbidden(*args, **kwargs):
        raise AssertionError("completed 不得进入 fresh-angle")

    monkeypatch.setattr(bm, "_arm_fresh_angle_retry", forbidden)
    result = _run(bm.autopilot_tick("parent"))
    assert manager.started == []
    assert result["started"] == 0


@pytest.mark.parametrize(
    ("config", "should_start"),
    [
        ({"no_attachments": True, "completion_reason": "no_attachments"}, False),
        ({"completion_reason": "wrong_flag_cap"}, False),
        ({"completion_reason": "platform_transient"}, True),
        ({"completion_reason": "env_unreachable"}, True),
    ],
)
def test_autopilot_exclusions_never_arm_fresh(monkeypatch, config, should_start):
    sub = _sub(**config)
    bm, manager, _ = _install_autopilot(monkeypatch, sub, attempts=1)

    async def forbidden(*args, **kwargs):
        raise AssertionError("排除项不得进入 fresh-angle")

    monkeypatch.setattr(bm, "_arm_fresh_angle_retry", forbidden)
    result = _run(bm.autopilot_tick("parent"))
    assert bool(manager.started) is should_start
    assert result["started"] == int(should_start)
