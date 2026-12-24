"""Wrong-flag burst cooldown: pure calculation and report_flag integration."""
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

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import events as event_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.flag_burst import (  # noqa: E402
    candidate_hash,
    evaluate_flag_burst,
    evidence_hash,
)
from backend.ctfagent.scope import Scope  # noqa: E402

PID = "flag_burst_test"


def _flag_event(ts: float, value: str, *, correct: bool = False, error: str = "") -> dict:
    payload = {"value": value, "correct": correct}
    if error:
        payload["error"] = error
    return {"ts": ts, "type": "flag", "payload": payload}


def test_two_distinct_errors_do_not_cooldown_and_duplicates_count_once():
    events = [
        _flag_event(100.0, "flag{wrong-a}"),
        _flag_event(100.5, "flag{wrong-a}"),
        {"ts": 101.0, "type": "flag", "payload": {
            "correct": False, "candidate_hash": candidate_hash("flag{wrong-a}"),
        }},
        _flag_event(102.0, "flag{wrong-b}"),
        _flag_event(103.0, "flag{transport}", error="timeout"),
    ]
    state = evaluate_flag_burst(events, now=104.0)
    assert state["recent_60s"] == 2
    assert state["cooldown"] == 0
    assert state["evidence_required"] is False


def test_three_errors_cooldown_starts_at_latest_error():
    events = [
        _flag_event(100.0, "flag{wrong-a}"),
        _flag_event(104.0, "flag{wrong-b}"),
        _flag_event(108.0, "flag{wrong-c}"),
    ]
    active = evaluate_flag_burst(events, now=110.0)
    assert active["recent_60s"] == 3
    assert active["cooldown"] == pytest.approx(28.0)
    assert active["evidence_required"] is True

    ended = evaluate_flag_burst(events, now=138.0)
    assert ended["recent_60s"] == 3
    assert ended["cooldown"] == 0
    assert ended["evidence_required"] is True


@pytest.fixture()
def harness(tmp_path, monkeypatch):
    loop = asyncio.new_event_loop()
    database = db_mod.Database(str(tmp_path / "burst.db"))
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
    monkeypatch.setattr(T, "_schedule_milestone", lambda *_a, **_kw: None)

    async def progress_unavailable(_project):
        return {"refreshed": False}

    monkeypatch.setattr(T.bm, "refresh_submission_progress", progress_unavailable)

    def make_ctx() -> AgentContext:
        scope = Scope(targets=["10.0.0.8"], mode="strict")
        ctx = AgentContext(
            project_id=PID,
            workspace_dir=str(tmp_path / "ws"),
            loot_dir=str(tmp_path / "loot"),
            scope=scope,
            guard=Guard(scope),
        )
        ctx.project = {"id": PID, "config": {"flag_count": 2}}
        ctx.objective = "flag"
        ctx.benchmark = {"unique_code": "burst-code"}
        ctx.active_host = "10.0.0.8"
        ctx.flags_needed = 2
        return ctx

    def run(coro):
        return loop.run_until_complete(coro)

    def add_output(flag: str) -> None:
        run(database.execute(
            "INSERT INTO events(project_id, ts, type, payload) VALUES(?,?,?,?)",
            (PID, clock[0], "tool_result", json.dumps({"stdout_preview": "got " + flag})),
        ))

    def submit(ctx, tools, flag: str, **extra) -> dict:
        add_output(flag)
        args = {"flag": flag, **extra}
        return run(tools["report_flag"](args))

    def rows(event_type: str) -> list[dict]:
        found = run(database.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type=? ORDER BY id",
            (PID, event_type),
        ))
        return [json.loads(row["payload"]) for row in found]

    yield SimpleNamespace(
        db=database, clock=clock, make_ctx=make_ctx, run=run,
        submit=submit, rows=rows,
    )
    run(database.close())
    loop.close()


def _tools(ctx) -> dict:
    return {tool._ctfagent_name: tool for tool in T.build_ctfagent_tools(ctx)}


def _platform(monkeypatch, verdicts: list[bool]) -> list[str]:
    calls: list[str] = []

    async def submit_flag(_project, flag):
        calls.append(flag)
        correct = verdicts[len(calls) - 1]
        result = {"correct": correct, "awarded": 100 if correct else 0}
        if correct:
            result.update({"correct_flag_count": 1, "total_flag_count": 2})
        return result

    monkeypatch.setattr(T.bm, "submit_flag", submit_flag)
    return calls


def _three_wrong(h, ctx, tools) -> None:
    for index, at in enumerate((1000.0, 1006.0, 1012.0)):
        h.clock[0] = at
        result = h.submit(ctx, tools, f"flag{{wrong-{index}}}", host="10.0.0.8")
        assert result.get("is_error") is True


def test_report_flag_two_errors_then_third_cools_without_platform_or_stop(
    harness, monkeypatch,
):
    calls = _platform(monkeypatch, [False, False, False, True])
    ctx = harness.make_ctx()
    tools = _tools(ctx)

    harness.clock[0] = 1000.0
    first = harness.submit(ctx, tools, "flag{wrong-0}", host="10.0.0.8")
    harness.clock[0] = 1006.0
    second = harness.submit(ctx, tools, "flag{wrong-1}", host="10.0.0.8")
    assert "突发冷却" not in first["content"][0]["text"]
    assert "突发冷却" not in second["content"][0]["text"]

    harness.clock[0] = 1012.0
    third = harness.submit(ctx, tools, "flag{wrong-2}", host="10.0.0.8")
    assert "30.0 秒" in third["content"][0]["text"]
    assert ctx.goal_reached is False
    assert getattr(ctx, "wrong_flag_cap_hit", False) is False
    assert getattr(ctx, "stop_reason", "") != T.WRONG_FLAG_CAP_STOP_REASON
    assert T.WRONG_FLAG_CAP == 20

    harness.clock[0] = 1015.0
    blocked = harness.submit(
        ctx, tools, "flag{new-candidate}", host="10.0.0.8", evidence="verified output",
    )
    text = blocked["content"][0]["text"]
    assert blocked.get("is_error") is True
    assert "剩余 27.0 秒" in text and "检查点" in text and "任务不会终止" in text
    assert calls == ["flag{wrong-0}", "flag{wrong-1}", "flag{wrong-2}"]

    burst = harness.rows("flag_burst")
    assert len(burst) == 1
    assert set(burst[0]) == {"candidate_hash", "evidence_hash", "recent_60s", "cooldown"}
    assert burst[0]["recent_60s"] == 3 and burst[0]["cooldown"] == pytest.approx(30.0)
    assert "flag{wrong-2}" not in json.dumps(burst)
    wrong_events = harness.rows("flag")
    assert len(wrong_events) == 3
    assert all({"candidate_hash", "evidence_hash", "recent_60s", "cooldown"} <= set(e)
               for e in wrong_events)


def test_cooldown_recovers_from_db_after_restart_and_uses_no_network(harness, monkeypatch):
    calls = _platform(monkeypatch, [False, False, False, True])
    original = harness.make_ctx()
    _three_wrong(harness, original, _tools(original))

    # A new context has no in-memory submission/cooldown attributes: this is the restart.
    restarted = harness.make_ctx()
    harness.clock[0] = 1020.0
    result = harness.submit(
        restarted, _tools(restarted), "flag{after-restart}",
        host="10.0.0.8", evidence="fresh evidence",
    )
    assert "剩余 22.0 秒" in result["content"][0]["text"]
    assert len(calls) == 3
    assert getattr(restarted, "wrong_flag_cap_hit", False) is False
    assert restarted.goal_reached is False


def test_post_cooldown_requires_evidence_and_source_then_correct_recovers(
    harness, monkeypatch,
):
    calls = _platform(monkeypatch, [False, False, False, True])
    ctx = harness.make_ctx()
    tools = _tools(ctx)
    _three_wrong(harness, ctx, tools)

    harness.clock[0] = 1042.0  # exactly 30 seconds after the latest error
    missing_both = harness.submit(ctx, tools, "flag{right-after-burst}")
    text = missing_both["content"][0]["text"]
    assert "非空 evidence" in text and "node_key 或 host" in text and "未调用平台" in text
    assert len(calls) == 3

    missing_source = harness.submit(
        ctx, tools, "flag{right-after-burst}", evidence="read from /flag via shell",
    )
    assert "node_key 或 host" in missing_source["content"][0]["text"]
    assert len(calls) == 3

    accepted = harness.submit(
        ctx, tools, "flag{right-after-burst}",
        node_key="shell:www-data", evidence="read from /flag via shell",
    )
    assert not accepted.get("is_error"), accepted
    assert len(calls) == 4
    assert ctx.goal_reached is False  # one of two flags; recovery itself is not success
    assert getattr(ctx, "wrong_flag_cap_hit", False) is False

    recovered = harness.rows("burst_recovered")
    assert len(recovered) == 1
    assert set(recovered[0]) == {"candidate_hash", "evidence_hash", "recent_60s", "cooldown"}
    assert recovered[0] == {
        "candidate_hash": candidate_hash("flag{right-after-burst}"),
        "evidence_hash": evidence_hash("read from /flag via shell"),
        "recent_60s": 3,
        "cooldown": 0.0,
    }
    persisted = harness.run(harness.db.fetchall(
        "SELECT ts, type, payload FROM events WHERE project_id=? AND type IN "
        "('flag', 'burst_recovered')", (PID,),
    ))
    state = evaluate_flag_burst(persisted, now=1042.0)
    assert state["recent_60s"] == 0
    assert state["cooldown"] == 0
    assert state["evidence_required"] is False


def test_existing_five_second_spacing_and_same_value_dedup_remain(harness, monkeypatch):
    calls = _platform(monkeypatch, [False, True])
    ctx = harness.make_ctx()
    tools = _tools(ctx)
    harness.clock[0] = 1000.0
    harness.submit(ctx, tools, "flag{same-wrong}", host="10.0.0.8")

    harness.clock[0] = 1001.0
    too_soon = harness.submit(ctx, tools, "flag{another}", host="10.0.0.8")
    assert "不足 5 秒" in too_soon["content"][0]["text"]
    assert len(calls) == 1

    harness.clock[0] = 1006.0
    duplicate = harness.submit(ctx, tools, "flag{same-wrong}", host="10.0.0.8")
    assert "不要重复提交同一个值" in duplicate["content"][0]["text"]
    assert len(calls) == 1


@pytest.mark.parametrize("is_completed, expected_done", [(True, True), (False, False)])
def test_platform_progress_completion_and_hint_conversion(
    harness, monkeypatch, is_completed, expected_done,
):
    calls = _platform(monkeypatch, [True])
    ctx = harness.make_ctx()
    # Deliberately stale local config: a partial platform response must replace it.
    ctx.project["config"]["flag_count"] = 1
    ctx.flags_needed = 1
    tools = _tools(ctx)
    refreshes = []
    conversions = []
    full_stops = []

    async def refresh(project):
        refreshes.append(project)
        return {
            "refreshed": True,
            "correct_flag_count": 2 if is_completed else 1,
            "total_flag_count": 2,
            "is_completed": is_completed,
        }

    async def note_conversion(project, kind, evidence_key, score=False):
        conversions.append((project, kind, evidence_key, score))
        return True

    async def no_milestone(*_args, **_kwargs):
        return None

    async def full_stop(stop_ctx):
        full_stops.append(stop_ctx)

    monkeypatch.setattr(T.bm, "refresh_submission_progress", refresh)
    monkeypatch.setattr(T.bm, "note_hint_conversion", note_conversion, raising=False)
    monkeypatch.setattr(T, "persist_milestone", no_milestone)
    monkeypatch.setattr(T, "request_full_score_stop", full_stop)

    result = harness.submit(ctx, tools, "flag{platform-verdict}", host="10.0.0.8")
    harness.run(asyncio.sleep(0))
    assert not result.get("is_error"), result
    assert calls == ["flag{platform-verdict}"] and refreshes == [ctx.project]
    assert ctx.flags_correct == (2 if is_completed else 1) and ctx.flags_needed == 2
    assert ctx.platform_completed is is_completed
    assert ctx.goal_reached is expected_done
    assert full_stops == ([ctx] if expected_done else [])
    assert conversions == [(
        ctx.project, "score", candidate_hash("flag{platform-verdict}"), True,
    )]
    if expected_done:
        assert "立即收工" in result["content"][0]["text"]
    else:
        assert "未齐" in result["content"][0]["text"]


def test_unknown_total_never_uses_default_one_to_finish(harness, monkeypatch):
    ctx = harness.make_ctx()
    ctx.project["config"].pop("flag_count", None)
    ctx.flags_needed = 1
    tools = _tools(ctx)

    async def submit_flag(_project, _flag):
        return {"correct": True, "correct_flag_count": 1, "awarded": 100}

    async def refresh(_project):
        return {"refreshed": True, "correct_flag_count": 1, "total_flag_count": None, "is_completed": False}

    monkeypatch.setattr(T.bm, "submit_flag", submit_flag)
    monkeypatch.setattr(T.bm, "refresh_submission_progress", refresh)
    result = harness.submit(ctx, tools, "flag{unknown-total}", host="10.0.0.8")
    assert not result.get("is_error"), result
    assert ctx.goal_reached is False
    assert "未确认总 flag 数" in result["content"][0]["text"]
