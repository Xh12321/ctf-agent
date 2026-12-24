"""T13：总旗数必须显式已知（flags_needed_known），默认 1 不得触发收工。

覆盖：
- cfg 无 flag_count + 平台 is_completed=1 面旗 → fail-closed 不收工，诊断日志 message 是 str；
- cfg flag_count=9 + 1 面旗 → 不收工；
- cfg flag_count=1 + 平台 total=1 → 正常收工；
- 平台 total=9 + 1 面旗 → 继续；
- total_score/awarded≈9 只做 inferred 辅助，不直接完成；单旗 total==award 不推断；
- session 初始化只把显式有效的 cfg.flag_count 标为 known；
- benchmark.refresh_submission_progress 缺总数保持 None，不用 1 填充。
"""
from __future__ import annotations

import asyncio
import json
import sys
import time as real_time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as bm  # noqa: E402
from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import events as event_mod  # noqa: E402
from backend.ctfagent.agents import session as session_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "t13_multiflag"
PID_BM = "t13_bm_project"
UC = "t13-code"


@pytest.fixture()
def t13(tmp_path, monkeypatch):
    loop = asyncio.new_event_loop()
    database = db_mod.Database(str(tmp_path / "t13.db"))
    loop.run_until_complete(database.connect())
    for name, module in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        current = getattr(module, "db", None)
        if isinstance(current, db_mod.Database) and current is not database:
            monkeypatch.setattr(module, "db", database, raising=False)

    clock = [1000.0]
    monkeypatch.setattr(T, "time", SimpleNamespace(
        time=lambda: clock[0], monotonic=real_time.monotonic,
    ))
    monkeypatch.setattr(T, "now", lambda: clock[0])
    monkeypatch.setattr(event_mod, "now", lambda: clock[0])

    async def no_burst(*_args, **_kwargs):
        return {"recent_60s": 0, "cooldown": 0.0, "last_error_at": 0.0,
                "evidence_required": False}

    async def yes(*_args, **_kwargs):
        return True

    async def no(*_args, **_kwargs):
        return False

    async def no_note(*_args, **_kwargs):
        return None

    monkeypatch.setattr(T, "_flag_burst_state", no_burst)
    monkeypatch.setattr(T, "_flag_appears_in_output", yes)
    monkeypatch.setattr(T, "_flag_already_rejected", no)
    monkeypatch.setattr(T, "_note_flag_candidate", no_note)
    monkeypatch.setattr(T, "_schedule_milestone", lambda *_a, **_k: None)

    def run(coro):
        return loop.run_until_complete(coro)

    def make_ctx(*, flag_count=None, total_score=None, flags_needed=1):
        scope = Scope(targets=[], mode="strict")
        ctx = AgentContext(
            project_id=PID,
            workspace_dir=str(tmp_path / "ws"),
            loot_dir=str(tmp_path / "loot"),
            scope=scope,
            guard=Guard(scope),
        )
        cfg = {"benchmark": {"unique_code": UC}}
        if flag_count is not None:
            cfg["flag_count"] = flag_count
        if total_score is not None:
            cfg["total_score"] = total_score
        ctx.project = {"id": PID, "config": cfg}
        ctx.objective = "flag"
        ctx.benchmark = {"unique_code": UC}
        ctx.active_host = "10.0.0.8"
        ctx.flags_needed = flags_needed
        return ctx

    def add_output(flag):
        run(database.execute(
            "INSERT INTO events(project_id, ts, type, payload) VALUES(?,?,?,?)",
            (PID, clock[0], "tool_result", json.dumps({"stdout_preview": "got " + flag})),
        ))

    def submit(ctx, flag, **extra):
        add_output(flag)
        ctx._last_flag_submit_at = 0.0
        tools = {tool._ctfagent_name: tool for tool in T.build_ctfagent_tools(ctx)}
        return run(tools["report_flag"]({"flag": flag, "host": "10.0.0.8", **extra}))

    def rows(event_type):
        found = run(database.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type=? ORDER BY id",
            (PID, event_type),
        ))
        return [json.loads(row["payload"] or "{}") for row in found]

    def seed_project(config):
        run(database.execute(
            "INSERT INTO projects(id, name, kind, target, ports, scope, config, status,"
            " parent_id, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (PID_BM, PID_BM, "single", None, None, "{}", json.dumps(config),
             "idle", None, 1.0, 1.0),
        ))
        return {"id": PID_BM, "parent_id": None, "config": config}

    def logs(pid=PID):
        found = run(database.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type='log' ORDER BY id",
            (pid,),
        ))
        return [json.loads(row["payload"] or "{}") for row in found]

    yield SimpleNamespace(
        db=database, clock=clock, run=run, make_ctx=make_ctx, submit=submit,
        rows=rows, logs=logs, seed_project=seed_project,
    )
    run(database.close())
    loop.close()


def _patch_submit(monkeypatch, **result):
    async def submit_flag(_project, _flag):
        return dict(result)

    monkeypatch.setattr(T.bm, "submit_flag", submit_flag)


def _patch_refresh(monkeypatch, result):
    async def refresh(_project):
        return dict(result)

    monkeypatch.setattr(T.bm, "refresh_submission_progress", refresh)


def _capture_full_stop(monkeypatch):
    calls = []

    async def full_stop(ctx):
        calls.append(ctx)

    async def milestone(*_args, **_kwargs):
        return None

    monkeypatch.setattr(T, "request_full_score_stop", full_stop)
    monkeypatch.setattr(T, "persist_milestone", milestone)
    return calls


def _text(result):
    return result["content"][0]["text"]


def test_unknown_total_is_completed_one_flag_does_not_finish(t13, monkeypatch):
    """cfg 无 flag_count + is_completed=true + 1 面旗：fail-closed 不收工。"""
    t13fs = _capture_full_stop(monkeypatch)
    _patch_submit(
        monkeypatch, correct=True, awarded=100,
        correct_flag_count=1, is_completed=True,
    )
    _patch_refresh(monkeypatch, {
        "refreshed": True, "correct_flag_count": 1,
        "total_flag_count": None, "is_completed": True,
    })
    ctx = t13.make_ctx()
    result = t13.submit(ctx, "flag{one-unknown}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.goal_reached is False
    assert ctx.flags_needed_known is False
    assert ctx.platform_completed is False
    assert t13fs == []
    assert "未确认总 flag 数" in _text(result)

    messages = [entry.get("message") for entry in t13.logs()]
    assert any(isinstance(m, str) and "总 flag 数未知" in m for m in messages), messages
    assert all(isinstance(m, str) for m in messages), messages


def test_configured_nine_flags_one_flag_does_not_finish(t13, monkeypatch):
    """cfg flag_count=9 + 1 面旗：即使 cfg 让 known=True，也不能收工。"""
    t13fs = _capture_full_stop(monkeypatch)
    _patch_submit(monkeypatch, correct=True, awarded=100, correct_flag_count=1)
    _patch_refresh(monkeypatch, {"refreshed": False})
    ctx = t13.make_ctx(flag_count=9)
    result = t13.submit(ctx, "flag{one-of-nine}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.flags_needed == 9
    assert ctx.flags_needed_known is True
    assert ctx.goal_reached is False
    assert t13fs == []
    assert "未齐" in _text(result)


def test_single_flag_with_platform_total_finishes(t13, monkeypatch):
    """cfg flag_count=1 + 平台显式 total=1：正常收工。"""
    full_calls = _capture_full_stop(monkeypatch)
    _patch_submit(
        monkeypatch, correct=True, awarded=100,
        correct_flag_count=1, total_flag_count=1, is_completed=True,
    )
    _patch_refresh(monkeypatch, {"refreshed": False})
    ctx = t13.make_ctx(flag_count=1)
    result = t13.submit(ctx, "flag{only-one}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.flags_needed == 1 and ctx.flags_needed_known is True
    assert ctx.goal_reached is True
    assert full_calls == [ctx]
    assert "立即收工" in _text(result)


def test_platform_total_nine_one_flag_continues(t13, monkeypatch):
    """平台显式 total=9 + 1 面旗：设置 known 但继续，不得完成。"""
    t13fs = _capture_full_stop(monkeypatch)
    _patch_submit(
        monkeypatch, correct=True, awarded=100,
        correct_flag_count=1, total_flag_count=9,
    )
    _patch_refresh(monkeypatch, {"refreshed": False})
    ctx = t13.make_ctx()
    result = t13.submit(ctx, "flag{one-of-nine-platform}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.flags_needed == 9
    assert ctx.flags_needed_known is True
    assert ctx.goal_reached is False
    assert t13fs == []
    assert "未齐" in _text(result)


def test_score_ratio_nine_is_only_inferred_not_completed(t13, monkeypatch):
    """cfg 无 flag_count，total_score/awarded≈9：只记 inferred 辅助，不收工。"""
    t13fs = _capture_full_stop(monkeypatch)
    _patch_submit(monkeypatch, correct=True, awarded=100, correct_flag_count=1)
    _patch_refresh(monkeypatch, {"refreshed": False})
    ctx = t13.make_ctx(total_score=900)
    result = t13.submit(ctx, "flag{ratio-nine}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.flags_needed == 9
    assert ctx.flags_needed_inferred is True
    assert ctx.flags_needed_known is False
    assert ctx.goal_reached is False
    assert t13fs == []

    messages = [entry.get("message") for entry in t13.logs()]
    assert any(isinstance(m, str) and "≈9" in m and "不据此收工" in m
               for m in messages), messages
    assert all(isinstance(m, str) for m in messages), messages


def test_single_flag_score_ratio_is_not_inferred(t13, monkeypatch):
    """total_score==awarded 的单旗题不受 score 推断影响。"""
    _patch_submit(monkeypatch, correct=True, awarded=100, correct_flag_count=1)
    _patch_refresh(monkeypatch, {"refreshed": False})
    ctx = t13.make_ctx(total_score=100)
    result = t13.submit(ctx, "flag{single-score}")
    t13.run(asyncio.sleep(0))

    assert not result.get("is_error"), result
    assert ctx.flags_needed == 1
    assert ctx.flags_needed_inferred is False


@pytest.mark.parametrize("flag_count, expected, known", [
    (None, 1, False),
    (0, 1, False),
    (-3, 1, False),
    ("bad", 1, False),
    (9, 9, True),
    ("9", 9, True),
])
def test_session_init_only_marks_valid_flag_count_known(
    tmp_path, monkeypatch, flag_count, expected, known,
):
    monkeypatch.setattr(session_mod.settings, "workspaces_dir", str(tmp_path))
    cfg = {"objective": "flag"}
    if flag_count is not None:
        cfg["flag_count"] = flag_count
    project = {"id": f"t13-session-{flag_count}", "config": cfg}
    agent = session_mod.ProjectAgent(project, Scope(targets=[]))
    assert agent.ctx.flags_needed == expected
    assert agent.ctx.flags_needed_known is known


def _patch_platform_client(monkeypatch, challenges):
    class Client:
        async def list_challenges(self):
            return challenges

    async def client_for_sub(_project):
        return Client(), UC

    monkeypatch.setattr(bm, "_client_for_sub", client_for_sub)


def test_refresh_missing_total_stays_none_not_one(t13, monkeypatch):
    project = t13.seed_project({"benchmark": {"unique_code": UC}})
    _patch_platform_client(monkeypatch, [{
        "unique_code": UC, "correct_flag_count": 0, "is_completed": False,
    }])
    result = t13.run(bm.refresh_submission_progress(project))

    assert result["refreshed"] is True
    assert result["total_flag_count"] is None
    assert result["flag_count"] is None
    assert result["is_completed"] is False


def test_refresh_uses_explicit_valid_cfg_flag_count_only(t13, monkeypatch):
    project = t13.seed_project({
        "benchmark": {"unique_code": UC}, "flag_count": 0,
    })
    _patch_platform_client(monkeypatch, [{
        "unique_code": UC, "correct_flag_count": 0, "is_completed": False,
    }])
    result = t13.run(bm.refresh_submission_progress(project))

    assert result["refreshed"] is True
    assert result["total_flag_count"] is None


def test_refresh_contradictory_nine_flag_completion_is_blocked(t13, monkeypatch):
    project = t13.seed_project({
        "benchmark": {"unique_code": UC}, "flag_count": 9,
    })
    _patch_platform_client(monkeypatch, [{
        "unique_code": UC, "correct_flag_count": 1, "is_completed": True,
    }])
    result = t13.run(bm.refresh_submission_progress(project))

    assert result["refreshed"] is True
    assert result["correct_flag_count"] == 1
    assert result["total_flag_count"] == 9
    assert result["is_completed"] is False
    assert result["status"] == "partial"
