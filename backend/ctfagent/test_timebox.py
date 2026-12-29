"""题目级时间盒（2026-12-24）：按 分数×难度 给每题一个"到点该交账"的信号。

素材：hideonbush 2026-12-12 那一轮（204 会话 / 58 分钟 / 0 面旗）。注意力不是按
"增量/分"分的：004 镜中人（900）吃了 763 次调用、29% 输出、50 分钟仍 0 旗；002 死手
（800、12-03 读白盒一把过）只拿到 90 次调用、7 分钟。当时唯一相关信号是"连续无高质量
进展轮数"这个**全局**计数，没有"这一题投入了多少、换回了什么"。

这里钉住三件事：预算怎么算、到点说什么话、简报/御主提示词真接上了。
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import timebox  # noqa: E402


# ---------------------------------------------------------------- 1) 预算

def test_budget_scales_with_score_difficulty_and_flag_count():
    easy = timebox.budget_minutes(300, "easy")
    hard = timebox.budget_minutes(300, "hard")
    big = timebox.budget_minutes(1000, "hard")
    assert easy < hard < big                    # 分数/难度都得往上走
    assert timebox.budget_minutes(300, "easy") == 16
    assert timebox.budget_minutes(900, "hard") == 47     # 004 那题
    assert timebox.budget_minutes(800, "hard") == 44     # 002 那题
    # 多旗题按 sqrt 近似开方增长不了那么快，这里用 1+0.25(n-1) 给一点增量
    assert timebox.budget_minutes(500, "hard", flags=2) > timebox.budget_minutes(500, "hard")


def test_budget_is_clamped():
    assert timebox.budget_minutes(0, "easy") >= timebox.SOFT_FLOOR
    assert timebox.budget_minutes(99999, "insane", flags=5) <= timebox.HARD_CAP
    # 未知难度按 1.0 处理，不抛
    assert timebox.budget_minutes(500, "???") == timebox.budget_minutes(500, "medium")


# ---------------------------------------------------------------- 2) 阶段与话术

def test_stage_boundaries():
    assert timebox.stage(10, 40) == "within"
    assert timebox.stage(32, 40) == "closing"      # 80%
    assert timebox.stage(40, 40) == "checkpoint"   # 100%
    assert timebox.stage(59, 40) == "checkpoint"
    assert timebox.stage(60, 40) == "over"         # 150%


def test_within_stage_stays_silent():
    """没到 80% 就别往简报里塞字（简报每轮都进上下文）。"""
    assert timebox.render(10, 40) == ""


def test_closing_asks_for_one_straight_line():
    text = timebox.render(33, 40, score=900, difficulty="hard")
    assert "82%" in text and "900 分/hard" in text
    assert "一条通往旗的直线动作" in text and "不要再开新面" in text


def test_checkpoint_demands_increment_vs_investment():
    text = timebox.render(41, 40, score=900, difficulty="hard")
    assert "到点交账" in text
    assert "可复核事实" in text and "≤15 分钟" in text
    assert "继续/换题" in text


def test_checkpoint_with_stall_tells_you_to_yield_the_lane():
    text = timebox.render(41, 40, score=900, difficulty="hard", no_progress=3)
    assert "连续 3 轮无高质量进展" in text and "低频守候" in text


def test_over_budget_allows_only_closure_or_leaving():
    text = timebox.render(61, 40, score=900, difficulty="hard")
    assert "超支" in text
    assert "一击收口" in text and "换题" in text
    assert "禁止再喷口令" in text


# ---------------------------------------------------------------- 3) 读项目 / 真数据

def test_parse_ts_accepts_the_shapes_we_store():
    assert timebox.parse_ts("2026-12-12 12:33:44") is not None
    assert timebox.parse_ts("2026-12-12T12:33:44Z") == timebox.parse_ts("2026-12-12 12:33:44")
    assert timebox.parse_ts(1765542824) == 1765542824
    assert timebox.parse_ts("") is None and timebox.parse_ts(None) is None


def test_score_of_reads_benchmark_then_config():
    proj = {"config": {"benchmark": {"total_score": 900, "difficulty": "hard", "flag_count": 1}}}
    assert timebox.score_of(proj) == (900.0, "hard", 1)
    flat = {"config": {"total_score": 300, "difficulty": "easy"}}
    assert timebox.score_of(flat)[0] == 300.0
    assert timebox.score_of({}) == (0.0, "", 1)


def test_line_for_project_replays_the_004_sink():
    """真数据回放：004 从 12:33:44 起，到 13:31:39 已经是 57/47 分钟（121%）。"""
    proj = {"created_at": "2026-12-12 12:33:44",
            "config": {"benchmark": {"total_score": 900, "difficulty": "hard", "flag_count": 1}}}
    now = dt.datetime(2026, 12, 12, 13, 31, 39, tzinfo=dt.timezone.utc).timestamp()
    line = timebox.line_for_project(proj, now=now)
    assert "已用 57/47 分钟" in line and "121%" in line and "到点交账" in line


def test_non_benchmark_project_stays_silent():
    assert timebox.line_for_project({"created_at": "2026-12-12 12:33:44"}) == ""
    assert timebox.line_for_elapsed(3600, {}) == ""


def test_no_created_at_means_no_elapsed_guess():
    proj = {"config": {"benchmark": {"total_score": 900, "difficulty": "hard"}}}
    assert timebox.elapsed_minutes(proj) == 0
    assert timebox.line_for_project(proj) == ""          # 0 分钟 → within → 空


def test_deadline_formats_utc_hhmm():
    proj = {"created_at": "2026-12-12 12:33:44",
            "config": {"benchmark": {"total_score": 900, "difficulty": "hard"}}}
    assert timebox.deadline(proj) == "13:20"             # 12:33 + 47 分钟


# ---------------------------------------------------------------- 4) 接线

def test_supervisor_brief_block_carries_the_line():
    from backend.ctfagent.engine.supervisor_brief import SupervisorFacts, _facts_block

    with_box = _facts_block(SupervisorFacts(quality="none", timebox_line="- 时间盒：已用 57/47 分钟"))
    assert "时间盒：已用 57/47 分钟" in with_box
    without = _facts_block(SupervisorFacts(quality="none"))
    assert "时间盒" not in without                        # 没到点/非评测题一个字不加


def test_brief_and_supervisor_prompt_are_wired():
    sup = (REPO / "backend/ctfagent/engine/supervise.py").read_text(encoding="utf-8")
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    sysp = (REPO / "backend/ctfagent/engine/ai_supervisor.py").read_text(encoding="utf-8")
    assert "line_for_project as _timebox_line" in sup
    assert "timebox_line=_tbox" in sup
    assert "line_for_elapsed as _timebox_elapsed" in loop
    assert "timebox_line=_tbox_line" in loop
    assert "「时间盒」一行是硬账" in sysp
