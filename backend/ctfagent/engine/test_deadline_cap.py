"""回合截止夹钳：这一发要跑多久，不能超过本回合剩下的时间。

## 为什么（与具体题目无关）

回合有硬截止，到点那一刻正在跑的 `run_cmd` 会被连锅端掉：进程被杀、**输出全丢**、
模型还白花一次上下文去读一段没有结果的调用。最贵的形状是 `run_cmd timeout=0`（不限时）
跑一个本地求解/编译：40 秒后回合到点，那一发什么都没有。

做法是**夹住而不是拒发**：夹住至少能拿到部分输出（多数命令前几十秒就有可用信息），
而且必须明说"时间窗被压过"——否则模型会把"没跑完"读成"这路不通"。

断言：
1. 本回合没截止（`remaining=None`）→ 什么都不改（老行为）；
2. 没写超时 / 写 0（不限时）+ 有截止 → 压到剩余时间（留 2 秒收尾余量）；
3. 自己写得更短 → 不压、不唠叨；
4. 只剩个位数秒 → 给 1 秒并说明（不装看不见）；
5. 说明里带"本回合只剩 N 秒"和压前/压后的值；
6. 接线：回合开始时盖截止戳、`run_cmd` 用夹钳、返回文本前面带那句说明。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import deadline_cap as dc  # noqa: E402


def test_no_deadline_changes_nothing():
    assert dc.clamp(None, None) == (None, "")
    assert dc.clamp(120, None) == (120, "")
    assert dc.clamp(0, None) == (None, "")


def test_unlimited_request_is_capped_to_the_turn_window():
    new, note = dc.clamp(0, remaining=100.0)
    assert new == 98 and "本回合只剩 100 秒" in note and "不限时" in note


def test_too_long_request_is_capped_with_both_numbers():
    new, note = dc.clamp(600, remaining=90.0)
    assert new == 88 and "600 秒" in note and "88" in note


def test_a_shorter_request_is_left_alone():
    new, note = dc.clamp(20, remaining=300.0)
    assert (new, note) == (20, "")


def test_almost_no_time_still_runs_but_says_so():
    new, note = dc.clamp(300, remaining=3.0)
    assert new == 1 and "只剩 3 秒" in note
    new2, note2 = dc.clamp(0, remaining=0.0)
    assert new2 == 1 and note2


def test_garbage_input_does_not_raise():
    assert dc.clamp("abc", remaining=100.0)[0] == 98
    assert dc.clamp(60, remaining="x") == (None, "")


def test_wiring_sets_the_deadline_and_uses_the_clamp():
    ctx_src = (REPO / "backend/ctfagent/agents/context.py").read_text(encoding="utf-8")
    assert "turn_deadline_mono" in ctx_src and "def turn_remaining" in ctx_src

    loop_src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = loop_src.index("turn_deadline_mono = (")
    assert "_t_deadline.monotonic() + float(timeout)" in loop_src[i:i + 200]

    tools_src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    j = tools_src.index("_dc.clamp(timeout, _remaining)")
    assert "from ..engine import deadline_cap as _dc" in tools_src[j - 300:j]
    assert "body = _deadline_note + " in tools_src
