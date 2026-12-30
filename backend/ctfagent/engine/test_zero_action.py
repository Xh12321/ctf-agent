"""零工具回合：只说话不动手，不能一直付监督与观察者的钱。

## 素材（本地靶场复现，2026-12-31）

用 `tools/local_range/e2e_demo.py` + 只回文本的剧本
（`tools/local_range/scenarios/zero_action_spin.json`）跑：

- 40 秒里 **94 个回合、0 次工具调用**，期间只打了 2 条"空转"提示，什么都没拦住；
- 同样的形状在真平台那轮日志里是 **78 个会话 0 次工具调用**。

既有的"空回合"检测认的是 `tool_uses==0 且 文本<20 字`（会话已死、秒回空）。这里的
零工具回合**写了一大段话**，正好躲过它。

断言：

1. 第 1 个零工具回合不吭声（有时真的就只是在读）；
2. 第 2 个起给一句"必须动手"，带建议动作时点名它；
3. 做不到 6 个回合就不收 —— 而且没过最短猎面时间也不收（避免十几秒关容器白丢分）；
4. 夺旗 / 环境已关时立刻收；
5. loop 真的接了：计数只看 `tool_uses`，不看字数；提示挂在 `must-act` 这个 key 上，
   能被 `🛈 本回合提示` 那行观测到。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import zero_action as za  # noqa: E402


def test_first_turn_is_not_nagged():
    assert za.note(0) == "" and za.note(1) == ""


def test_second_turn_demands_a_tool_call():
    text = za.note(2)
    assert "必须至少调用一次工具" in text and "连续 2 回合" in text


def test_suggestion_is_named_when_given():
    text = za.note(3, suggest="http_request http://10.0.0.5/login")
    assert "http_request http://10.0.0.5/login" in text


def test_stop_waits_for_both_the_streak_and_the_min_hunt_window():
    assert za.should_stop(5, elapsed_sec=999, min_hunt_sec=0) is False
    # 连续够多，但还没过最短猎面 → 不收（这会白丢分）
    assert za.should_stop(6, elapsed_sec=30, min_hunt_sec=240) is False
    assert za.should_stop(6, elapsed_sec=300, min_hunt_sec=240) is True


def test_goal_or_closed_env_stops_immediately():
    assert za.should_stop(6, elapsed_sec=0, min_hunt_sec=240, goal_reached=True) is True
    assert za.should_stop(6, elapsed_sec=0, min_hunt_sec=240, env_closed=True) is True


def test_bad_input_never_raises():
    assert za.note(None) == ""
    assert za.should_stop("x", elapsed_sec=None, min_hunt_sec=None) is False


def test_loop_counts_tool_uses_not_text_length():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index('if int(result.get("tool_uses") or 0) == 0:')
    assert "talk_streak += 1" in src[i:i + 120]
    j = src.index("_act_note = _za.note(talk_streak)")
    assert "_hint_mark(project_id, 'must-act', _act_note)" in src[j:j + 300]
    k = src.index("_za2.should_stop(")
    assert "_save_hunt(completed_turn)" in src[k:k + 800]
