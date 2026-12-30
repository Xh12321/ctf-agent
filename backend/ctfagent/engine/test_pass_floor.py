"""收工读数下限（`engine/pass_floor.py`）的判据与接线锚定。"""
from __future__ import annotations

import pathlib

from ctfagent.engine import pass_floor as pf


def test_goal_reached_is_silent():
    # 通关收工是好事，不该被读成"提前放手"。
    assert pf.line(used_sec=60, budget_sec=3600, reason="goal_reached", goal=True) == ""


def test_unknown_budget_or_used_is_silent():
    # "不知道"不等于"用得少"：缺任何一个数都不打。
    assert pf.line(used_sec=60, budget_sec=0, reason="empty_rounds") == ""
    assert pf.line(used_sec=None, budget_sec=3600, reason="empty_rounds") == ""
    assert pf.line(used_sec=60, budget_sec=None, reason="empty_rounds") == ""


def test_normal_consumption_is_silent():
    # 预算用掉一半才收：正常消耗，不是读数要管的事。
    assert pf.line(used_sec=1800, budget_sec=3600, reason="empty_rounds") == ""


def test_threshold_edge_is_exact():
    # 边界：== 25% 不打，24.9% 打（阈值是"少于四分之一"）。
    assert pf.line(used_sec=900, budget_sec=3600, reason="empty_rounds") == ""
    got = pf.line(used_sec=864, budget_sec=3600, reason="empty_rounds")
    assert "预算只用了 24%" in got


def test_early_stop_says_the_numbers_and_the_next_move():
    got = pf.line(used_sec=432, budget_sec=3600, reason="empty_rounds")
    assert got.startswith("🛈 本遍收工读数：")
    assert "12%" in got and "empty_rounds" in got and "空转停的" in got
    # 落点必须是"下一遍换进入方式"，而不是"再排一遍"。
    assert "换入口" in got and "换视角" in got
    assert "不是把同样的动作再排一遍" in got


def test_external_reasons_are_silent():
    # 墙钟硬停/轮次上限/环境到期/人手停/错旗熔断：外部结束的，不是放弃。
    for reason in ("runtime_cap", "turn_cap", "env_closed", "env_unreachable",
                   "environment_blocked", "wrong_flag_cap", "user_stop",
                   "shutdown", "cancelled", "entry_dead"):
        assert pf.line(used_sec=30, budget_sec=3600, reason=reason) == "", reason


def test_zero_action_reason_is_readable():
    # 零工具回合停（只说话不动手）是"注意力先没了"的典型，必须有可读原因。
    got = pf.line(used_sec=120, budget_sec=3600, reason="zero_action_stop")
    assert "zero_action_stop" in got and "只说话不动手停的" in got


def test_note_dedupes_per_pass():
    pf.reset()
    line = pf.line(used_sec=30, budget_sec=3600, reason="empty_rounds")
    assert pf.note("p1", 1, line) is True
    # 同一遍再来一次（pct 已经爬到 2%）也不重复打
    assert pf.note("p1", 1, pf.line(used_sec=60, budget_sec=3600, reason="empty_rounds")) is False
    # 换一遍 / 换项目重新给一次
    assert pf.note("p1", 2, line) is True
    assert pf.note("p2", 1, line) is True
    # 空项目或空文本不打
    assert pf.note("", 1, line) is False and pf.note("p3", 1, "") is False
    pf.reset()


def test_missing_reason_still_reports():
    # 原因为空（老库/新路径）：仍是下界读数，但措辞里标明"未记原因"。
    got = pf.line(used_sec=30, budget_sec=3600, reason="")
    assert "未记原因" in got


def test_pct_and_classify_are_pure():
    assert pf.pct_of(900, 3600) == 25.0
    assert pf.pct_of(10, 0) is None
    info = pf.classify(used_sec=60, budget_sec=3600, reason="graph_idle")
    assert info["early"] is True and info["pct"] == 60 / 3600 * 100
    # 不改入参、可重复调用
    assert pf.classify(used_sec=60, budget_sec=3600, reason="graph_idle") == info


def test_wiring_anchor_in_loop():
    """接线锚定：`loop.py` 收口处真的按本遍已耗时/预算调了这条判据并 emit。"""
    src = pathlib.Path(__file__).with_name("loop.py").read_text(encoding="utf-8")
    assert "from .pass_floor import line as _pass_floor_line" in src
    assert "used_sec=_time.monotonic() - pass_started_mono" in src
    assert "budget_sec=float(budget or runtime_hard or 0)" in src
    assert "_pass_floor_note(project_id, pass_n, _pf_line)" in src
    assert '_pf_line' in src and 'await emit(project_id, "log", {"level": "info", "message": _pf_line}' in src
