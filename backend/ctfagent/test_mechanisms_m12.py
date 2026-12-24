"""M12 赛制层：第 2/3 遍「反向开局」框架（2026-12-11 机制移植）。

## 依据

tinyctfer（黑客松第 4）的赛时调度明确列了「多次失败后提示词动态变换」。
我们原来三遍用的是**同一套提示结构**，只把预算变长 —— 第 2 遍进来的模型看到的
还是「你是 XX 专家，去打这道题」，于是大概率重走第 1 遍的死路，
`excluded_paths()` 刚积累的失败数据等于白攒。

## 本文件锁死

1. 第 1 遍不注入任何框架文本（不为了一次没打过的题付 token）；
2. 第 2 遍：列出「上一遍已排除」的 (战术, 失败类型 × 次数)，并明令**禁止原样重试** + 换维度；
3. 第 3 遍：要求换角度（攻击面/身份/利用链），不重复前两遍路线；
4. 没有已排除数据时也要给框架（只给"换维度"的要求，不硬编造失败项）；
5. lead 与 worker 两条指令链都带上。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.loop import _pass_frame_note  # noqa: E402

EX = [
    {"strategy": "web_inject", "kind": "denied", "count": 6},
    {"strategy": "content_enum", "kind": "notfound", "count": 3},
]


def test_first_pass_has_no_frame():
    """第 1 遍不注入（上限情况：连已排除数据都不该让首遍变重）。"""
    assert _pass_frame_note(1, EX) == ""
    assert _pass_frame_note(0, EX) == ""
    assert _pass_frame_note(None, EX) == ""


def test_second_pass_lists_excluded_and_forbids_retry():
    note = _pass_frame_note(2, EX)
    assert "第 2 遍" in note
    assert "禁止原样重试" in note
    assert "web_inject" in note and "denied" in note and "×6" in note
    assert "换维度" in note
    assert "换入口" in note or "换工具链" in note


def test_third_pass_asks_for_new_angle():
    note = _pass_frame_note(3, EX)
    assert "第 3 遍" in note
    assert "换角度" in note
    assert "不要重复前两遍" in note


def test_frame_without_excluded_data():
    """没有失败数据时也要给要求，但不能编造失败项。"""
    note = _pass_frame_note(2, [])
    assert "第 2 遍" in note
    assert "换维度" in note
    assert "已排除" not in note, "没有数据时不许假装有"


def test_frame_caps_items_at_five():
    many = [{"strategy": f"t{i}", "kind": "denied", "count": i + 2} for i in range(9)]
    note = _pass_frame_note(2, many)
    assert note.count("denied") == 5, "最多列 5 条，避免把指令顶大"


def test_bad_inputs_are_safe():
    # 认不出遍次 → 按第 1 遍处理（不注入），不要抛异常
    assert _pass_frame_note("x", None) == ""
    assert _pass_frame_note(2, [None, 1, "x"]) .startswith("【本遍框架")


def test_wired_into_both_lead_and_worker():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert src.count("_pass_frame_note(") >= 2, "函数没被计算"
    # lead 与 worker 两条链都要注入
    assert src.count('+ (("\\n" + _pass_frame_text) if _pass_frame_text else "")') == 2
    # 必须排在「已排除路径」之前（先给框架，再给数据）
    i_frame = src.index('+ (("\\n" + _pass_frame_text)')
    i_excl = src.index('+ (("\\n" + _excluded_text)')
    assert i_frame < i_excl
