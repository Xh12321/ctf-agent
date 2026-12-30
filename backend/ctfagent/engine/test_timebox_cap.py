"""时间盒轻量硬闸：≥150% 时这一回合只再给 1 次动作（只挡 run_cmd / http_request）。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent import timebox  # noqa: E402
from backend.ctfagent.engine import timebox_cap as tc  # noqa: E402


def _project(score=100, difficulty="easy", elapsed_ratio=2.0):
    """造一个"已花掉 elapsed_ratio × 预算"的项目（用 created_at 反推）。"""
    import time

    b = timebox.budget_minutes(score, difficulty, [])
    started = time.time() - elapsed_ratio * b * 60.0
    return {
        "id": "p-cap",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "config": {"benchmark": {"score": score, "difficulty": difficulty}},
    }


def test_stage_detection_matches_timebox():
    tc.reset()
    assert tc.stage_of(_project(elapsed_ratio=0.1)) == "within"
    assert tc.stage_of(_project(elapsed_ratio=2.0)) == "over"


def test_only_one_action_per_turn_when_over():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    second = tc.check("http_request", p, "p1", "r1")
    assert "时间盒已超支" in second and "1 次" in second


def test_new_turn_gets_a_fresh_budget():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    assert tc.check("run_cmd", p, "p1", "r1") == ""
    assert tc.check("run_cmd", p, "p1", "r1")          # 第 2 次被挡
    assert tc.check("run_cmd", p, "p1", "r2") == ""    # 下一回合重新给 1 次


def test_bookkeeping_and_flag_tools_are_never_gated():
    tc.reset()
    p = _project(elapsed_ratio=2.0)
    for _ in range(5):
        assert tc.check("report_flag", p, "p1", "r1") == ""
        assert tc.check("write_file", p, "p1", "r1") == ""
        assert tc.check("coverage_mark", p, "p1", "r1") == ""
    # 这些调用不该把动作额度吃掉
    assert tc.check("run_cmd", p, "p1", "r1") == ""


def test_no_cap_before_over():
    tc.reset()
    p = _project(elapsed_ratio=0.5)
    for _ in range(5):
        assert tc.check("run_cmd", p, "p1", "r1") == ""


def test_non_benchmark_project_is_never_gated():
    tc.reset()
    for _ in range(5):
        assert tc.check("run_cmd", {"id": "x", "config": {}}, "p1", "r1") == ""


def test_wiring_gates_both_action_tools():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert src.count('_timebox_cap_error(ctx, "run_cmd")') == 1
    assert src.count('_timebox_cap_error(ctx, "http_request")') == 1
    # 交旗与写文件路径里不能出现这道闸
    i = src.index("async def report_flag")
    assert "_timebox_cap_error" not in src[i:i + 400]
