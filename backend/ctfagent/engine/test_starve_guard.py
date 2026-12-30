"""饿死检测：只看"有没有回合/事件"，不看题目内容。"""
from __future__ import annotations

from pathlib import Path

from ctfagent.engine import starve_guard as sg

REPO = Path(__file__).resolve().parents[3]
NOW = 1_800_000_000.0


def _row(pid, status, *, queued_at=None, last_ts=None):
    return {"id": pid, "status": status, "queued_at": queued_at, "last_ts": last_ts}


def test_queued_project_past_threshold_is_starved():
    rows = [_row("p_a", "queued", queued_at=NOW - 1200)]
    f = sg.classify(rows, now=NOW, queue_min=900)
    assert [x["kind"] for x in f] == ["queued_too_long"]
    assert f[0]["idle"] == 1200


def test_queued_project_inside_threshold_is_quiet():
    rows = [_row("p_a", "queued", queued_at=NOW - 300)]
    assert sg.classify(rows, now=NOW, queue_min=900) == []


def test_running_without_handle_is_zombie_even_without_events():
    rows = [_row("p_a", "running", last_ts=None, queued_at=None)]
    f = sg.classify(rows, now=NOW, running_ids=set(), silent_min=900)
    assert [x["kind"] for x in f] == ["silent_running"]


def test_running_with_handle_and_fresh_event_is_healthy():
    rows = [_row("p_a", "running", last_ts=NOW - 30)]
    assert sg.classify(rows, now=NOW, running_ids={"p_a"}) == []


def test_fresh_gap_between_sessions_is_not_a_zombie():
    """回合之间本来就有"没有句柄"的空隙：只有**长时间**没句柄又没事件才算僵尸。"""
    rows = [_row("p_a", "running", last_ts=NOW - 30)]
    assert sg.classify(rows, now=NOW, running_ids=set()) == []


def test_zombie_needs_stale_events_too():
    rows = [_row("p_a", "running", last_ts=NOW - 1800)]
    f = sg.classify(rows, now=NOW, running_ids=set())
    assert [x["kind"] for x in f] == ["silent_running"]


def test_running_with_handle_but_no_events_for_long_is_stalled():
    rows = [_row("p_a", "running", last_ts=NOW - 1800)]
    f = sg.classify(rows, now=NOW, running_ids={"p_a"}, silent_min=900)
    assert [x["kind"] for x in f] == ["stalled"]


def test_sorted_by_how_long_they_starved_and_ignores_other_statuses():
    rows = [
        _row("p_small", "queued", queued_at=NOW - 1000),
        _row("p_big", "queued", queued_at=NOW - 5000),
        _row("p_done", "done", last_ts=NOW - 99999),
    ]
    f = sg.classify(rows, now=NOW, queue_min=900)
    assert [x["id"] for x in f] == ["p_big", "p_small"]


def test_line_is_empty_without_findings():
    assert sg.line([]) == ""
    assert sg.line(None) == ""


def test_line_names_the_project_and_says_it_will_not_come_back():
    text = sg.line([{"id": "p_a", "kind": "queued_too_long", "idle": 1800}])
    assert "p_a" in text and "排队等槽" in text and "30 分钟" in text
    assert "不会自己回到回合里" in text


def test_line_surfaces_slot_pressure_when_slots_fewer_than_projects():
    text = sg.line([{"id": "p_a", "kind": "silent_running", "idle": 600}], slots=6, total=7)
    assert "6 / 题 7" in text and "注定要排队" in text


def test_claimer_speaks_once_per_shape_within_gap():
    c = sg.Claimer(gap=900)
    f = [{"id": "p_a", "kind": "queued_too_long", "idle": 1000}]
    assert c.claim(f, now=NOW) == f
    assert c.claim(f, now=NOW + 100) == []          # 去抖
    assert c.claim(f, now=NOW + 1000) == f          # 过了间隔再说一次
    other = [{"id": "p_a", "kind": "stalled", "idle": 1000}]
    assert c.claim(other, now=NOW + 1001) == other  # 换个形状要单独说


def test_sweep_is_safe_without_project_id():
    import asyncio

    assert asyncio.run(sg.sweep("")) == {"findings": [], "line": "", "total": 0}


def test_wiring_is_called_from_the_autopilot_tick():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    i = src.index("async def autopilot_tick")
    block = src[i:i + 40000]
    assert "starve_guard import sweep" in block
    assert "starve_line" in block and '"starve": starve_line' in block
