"""收尾判据表（2026-12-24）：**每种 `completion_reason` 会不会把题推进第二遍**。

CAPABILITY §35 那张表的可执行版本 —— 表里每一行都在这里钉一次，免得代码改了表没改。
判据本体不在这里重写：全部走 `hunt_clock.resolve_pass_state()`（唯一权威）。
"""
import pathlib

import pytest

from ctfagent.engine import hunt_clock as hc
from ctfagent.engine import zero_action as za

REPO = pathlib.Path(__file__).resolve().parents[3]


def _cfg_after_pass1(*, reason: str):
    """模拟"第一遍刚结束、原因 = reason"的现场。

    注意：`resolve_pass_state()` **不读 cfg 里的 `completion_reason`**，原因要显式作为参数传进去
    （调用方 `benchmark._pass_info` 就是这么传的）。表里这一行要写清楚，否则以为 cfg 里有就够了。
    """
    return {"hunt": {"pass_n": 1, "pass_elapsed_sec": 100.0, "turn": 30},
            "completion_reason": reason}


@pytest.mark.parametrize("reason", ["zero_action_stop", "graph_idle", "empty_rounds",
                                    "stall", "run_end", "turn_cap"])
def test_only_runtime_cap_advances_to_second_pass(reason):
    """除 `runtime_cap` 外，别的收尾都留在第一遍（题只会被再开一次第一遍）。"""
    out = hc.resolve_pass_state(_cfg_after_pass1(reason=reason), completion_reason=reason)
    assert out["advanced"] is False, reason
    assert out["hunt"]["pass_n"] == 1, reason
    assert out["allowed"] is True          # 允许再开，但仍是第一遍


def test_runtime_cap_advances_and_is_the_only_lever_to_pass_two():
    out = hc.resolve_pass_state(_cfg_after_pass1(reason="runtime_cap"),
                               completion_reason="runtime_cap")
    assert out["advanced"] is True
    assert out["hunt"]["pass_n"] == 2
    assert out["hunt"]["pass_elapsed_sec"] == 0.0


def test_third_pass_needs_targeted_retry_and_fourth_never_auto():
    cfg = {"hunt": {"pass_n": 2, "pass_budget_exhausted": True, "turn": 10},
           "completion_reason": "runtime_cap"}
    blocked = hc.resolve_pass_state(cfg, completion_reason="runtime_cap")
    assert blocked["allowed"] is False
    assert blocked["block_reason"] == "targeted_retry_required"
    allowed = hc.resolve_pass_state({**cfg, "targeted_retry": True},
                                    completion_reason="runtime_cap")
    assert allowed["allowed"] is True and allowed["hunt"]["pass_n"] == 3
    fourth = hc.resolve_pass_state(
        {"hunt": {"pass_n": 3, "pass_budget_exhausted": True}, "completion_reason": "runtime_cap",
         "targeted_retry": True}, completion_reason="runtime_cap")
    assert fourth["allowed"] is False
    assert fourth["block_reason"] == "pass_budget_exhausted"


def test_zero_action_thresholds_are_what_the_table_says():
    # 表里写的是"先要动手 2 个零工具回合、连续 6 个才收这一遍，且要过最短猎面"
    assert (za.FORCE_AFTER, za.STOP_AFTER) == (2, 6)
    assert za.should_stop(6, elapsed_sec=1, min_hunt_sec=60) is False   # 未过最短猎面
    assert za.should_stop(5, elapsed_sec=600, min_hunt_sec=60) is False  # 不到阈值
    assert za.should_stop(6, elapsed_sec=600, min_hunt_sec=60) is True


def test_loop_sets_the_reason_codes_the_table_names():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert 'pause_reason = "zero_action_stop"' in src
    assert 'pause_reason = "runtime_cap"' in src
    assert 'pause_reason = "turn_cap"' in src
    assert "if empty_streak >= 5:" in src      # 空回合熔断阈值
    # `pass_budget_exhausted` 只在 runtime_cap 分支里为真 —— 这是第二遍存在的唯一开关
    i = src.index('pause_reason = "runtime_cap"')
    assert "pass_budget_exhausted = ctf_clocks" in src[max(0, i - 1200):i + 200]
