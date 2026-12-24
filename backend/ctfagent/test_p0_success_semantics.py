"""P0 regression: wrong-flag circuit breaking is never a CTF success."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend import audit_trend as audit  # noqa: E402
from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.engine import loop as loop_mod  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "p0_success_semantics"
_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="session", autouse=True)
def _close_loop_at_end():
    yield
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    database = db_mod.Database(str(tmp_path / "t.db"))
    _run(database.connect())
    for name, module in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        current = getattr(module, "db", None)
        if isinstance(current, db_mod.Database) and current is not database:
            monkeypatch.setattr(module, "db", database, raising=False)
    yield database
    _run(database.close())


def _ctx(tmp_path, *, flag_count: int) -> AgentContext:
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id=PID,
        workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {
        "id": PID,
        "config": {
            "flag_count": flag_count,
            "benchmark": {"unique_code": "mk-p0"},
        },
    }
    ctx.objective = "flag"
    ctx.benchmark = {"unique_code": "mk-p0"}
    ctx.active_host = "10.0.0.5"
    ctx.flags_needed = flag_count
    ctx.flags_correct = 0
    return ctx


def _tools(ctx):
    return {tool._ctfagent_name: tool for tool in T.build_ctfagent_tools(ctx)}


def _event(database, type_: str, payload: dict):
    _run(database.execute(
        "INSERT INTO events(project_id, ts, type, payload) VALUES(?,?,?,?)",
        (PID, time.time(), type_, json.dumps(payload)),
    ))


def _submit_one(tools, ctx, database, flag: str):
    _event(database, "tool_result", {"stdout_preview": "got " + flag})
    ctx._last_flag_submit_at = 0.0
    return _run(tools["report_flag"]({"flag": flag, "host": "10.0.0.5"}))


def test_wrong_flag_cap_is_non_success_stop(tmpdb, tmp_path, monkeypatch):
    """The twentieth distinct rejected value must not set goal or completed."""
    async def no_burst(*_args, **_kwargs):
        return {"recent_60s": 0, "cooldown": 0.0, "last_error_at": 0.0,
                "evidence_required": False}

    # Isolate the global cap from the independent burst-cooldown policy.
    monkeypatch.setattr(T, "_flag_burst_state", no_burst)
    ctx = _ctx(tmp_path, flag_count=1)
    for i in range(T.WRONG_FLAG_CAP - 1):
        _event(tmpdb, "flag", {"value": f"flag{{old-wrong-{i}}}", "correct": False})

    async def rejected(_project, _flag):
        return {"correct": False, "awarded": 0}

    independent_calls = []

    async def fake_independent_stop(stop_ctx, reason):
        independent_calls.append((stop_ctx, reason))

    async def forbidden_full_score_stop(_ctx):
        raise AssertionError("wrong-flag cap must not use full-score stop")

    monkeypatch.setattr(T.bm, "submit_flag", rejected)
    monkeypatch.setattr(T, "request_independent_stop", fake_independent_stop)
    monkeypatch.setattr(T, "request_full_score_stop", forbidden_full_score_stop)
    tools = _tools(ctx)

    result = _submit_one(tools, ctx, tmpdb, "flag{last-wrong}")
    _run(asyncio.sleep(0))

    assert result.get("is_error") is True
    assert ctx.wrong_flag_cap_hit is True
    assert ctx.stop_reason == "wrong_flag_cap"
    assert ctx.goal_reached is False
    assert independent_calls == [(ctx, "wrong_flag_cap")]
    completion = loop_mod._completion_state(
        SimpleNamespace(ctx=ctx),
        goal=bool(ctx.goal_reached), exhausted=False, pause_reason=None,
    )
    assert completion == {
        "goal": False,
        "pause_reason": "wrong_flag_cap",
        "project_status": "idle",
        "run_status": "stopped",
    }
    accepted = _run(tmpdb.fetchall(
        "SELECT value FROM flags WHERE project_id=? AND correct=1", (PID,)))
    assert accepted == []


def test_completion_state_overrides_stale_goal_on_wrong_cap():
    """Defense in depth: even a stale goal bit cannot promote this stop reason."""
    ctx = SimpleNamespace(
        wrong_flag_cap_hit=True,
        stop_reason="wrong_flag_cap",
        goal_reached=True,
    )
    completion = loop_mod._completion_state(
        SimpleNamespace(ctx=ctx), goal=True, exhausted=False, pause_reason=None,
    )
    assert completion["goal"] is False
    assert completion["run_status"] == "stopped"
    assert completion["project_status"] == "idle"


def test_correct_full_flag_still_completes(tmpdb, tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, flag_count=1)
    full_stop_calls = []

    async def accepted(_project, _flag):
        return {
            "correct": True,
            "awarded": 100,
            "correct_flag_count": 1,
            "total_flag_count": 1,
            "matched_flag_index": 1,
        }

    async def fake_full_score_stop(stop_ctx):
        full_stop_calls.append(stop_ctx)

    async def no_milestone(*_args, **_kwargs):
        return None

    monkeypatch.setattr(T.bm, "submit_flag", accepted)
    monkeypatch.setattr(T, "request_full_score_stop", fake_full_score_stop)
    monkeypatch.setattr(T, "persist_milestone", no_milestone)
    monkeypatch.setattr(T, "_schedule_milestone", lambda *_a, **_kw: None)
    tools = _tools(ctx)

    result = _submit_one(tools, ctx, tmpdb, "flag{right}")
    _run(asyncio.sleep(0))

    assert not result.get("is_error")
    assert ctx.flags_correct == 1
    assert ctx.goal_reached is True
    assert getattr(ctx, "stop_reason", "") != "wrong_flag_cap"
    assert full_stop_calls == [ctx]
    completion = loop_mod._completion_state(
        SimpleNamespace(ctx=ctx), goal=True, exhausted=False, pause_reason=None,
    )
    assert completion["run_status"] == "completed"
    assert completion["project_status"] == "completed"
    assert completion["goal"] is True


def test_wrong_cap_blocks_ordinary_relaunch_before_run_creation(monkeypatch):
    handle = SimpleNamespace(status="running", hard_restart=False)

    class Manager:
        def __init__(self):
            self.dropped = []

        def get(self, _pid):
            return handle

        def _drop_handle(self, pid, dropped_handle):
            self.dropped.append((pid, dropped_handle))

    manager = Manager()
    statuses = []
    events = []

    async def fake_get_project(_pid):
        return {"id": PID, "config": {"completion_reason": "wrong_flag_cap"}}

    async def fake_update_status(_pid, status):
        statuses.append(status)

    async def fake_emit(_pid, type_, payload=None, **_kwargs):
        events.append((type_, payload or {}))

    monkeypatch.setattr(loop_mod, "get_project", fake_get_project)
    monkeypatch.setattr(loop_mod, "update_status", fake_update_status)
    monkeypatch.setattr(loop_mod, "emit", fake_emit)
    _run(loop_mod.run_project_loop(manager, PID))

    assert manager.dropped == [(PID, handle)]
    assert handle.status == "done"
    assert statuses == ["idle"]
    status_payloads = [payload for type_, payload in events if type_ == "status"]
    assert status_payloads == [{
        "status": "stopped", "goal_reached": False, "reason": "wrong_flag_cap",
    }]


def test_audit_solved_uses_flag_count_not_goal():
    false_goal_project = {
        "config": json.dumps({
            "flag_count": 2,
            "benchmark": {"correct_flag_count": 0},
        }),
        "goal_reached": 1,
    }
    assert audit.subproject_solved(false_goal_project, []) is False
    assert audit.subproject_solved({
        "config": json.dumps({
            "flag_count": 2,
            "benchmark": {"correct_flag_count": 2},
        }),
    }, []) is True
    assert audit.subproject_solved({
        "config": json.dumps({"benchmark": {}}),
    }, []) is False
    assert audit.subproject_solved({
        "config": json.dumps({"benchmark": {}}),
    }, [{"flag_index": None}]) is True


def test_audit_main_ignores_run_goal_and_counts_platform_flags(tmp_path, monkeypatch, capsys):
    data = tmp_path / "data"
    data.mkdir()
    connection = sqlite3.connect(data / "ctfagent.db")
    connection.executescript("""
        CREATE TABLE projects(
            id TEXT PRIMARY KEY, name TEXT, kind TEXT, created_at REAL,
            parent_id TEXT, config TEXT
        );
        CREATE TABLE runs(
            project_id TEXT, goal_reached INTEGER, started_at REAL, ended_at REAL
        );
        CREATE TABLE flags(project_id TEXT, flag_index INTEGER, correct INTEGER);
        CREATE TABLE events(project_id TEXT, type TEXT, payload TEXT);
        CREATE TABLE http_exchanges(project_id TEXT, method TEXT, url TEXT, status INTEGER);
        CREATE TABLE intents(project_id TEXT, status TEXT);
    """)
    connection.execute(
        "INSERT INTO projects VALUES(?,?,?,?,?,?)",
        ("parent", "round-p0", "benchmark", 1.0, None, "{}"),
    )
    kids = [
        ("wrong-cap", 1, {"flag_count": 1, "benchmark": {"correct_flag_count": 0}}, []),
        ("solved", 0, {"flag_count": 1, "benchmark": {"correct_flag_count": 1}}, [1]),
    ]
    for kid, goal, config, indices in kids:
        connection.execute(
            "INSERT INTO projects VALUES(?,?,?,?,?,?)",
            (kid, kid, "single", 2.0, "parent", json.dumps(config)),
        )
        connection.execute(
            "INSERT INTO runs VALUES(?,?,?,?)", (kid, goal, 1.0, 3601.0),
        )
        for index in indices:
            connection.execute(
                "INSERT INTO flags VALUES(?,?,1)", (kid, index),
            )
    connection.commit()
    connection.close()

    monkeypatch.chdir(tmp_path)
    audit.main()
    output = capsys.readouterr().out.strip().splitlines()
    fields = output[-1].split()
    assert fields[:3] == ["round-p0", "2", "1"], output[-1]
