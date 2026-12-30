"""专项御主与题面不匹配：连说两次「本专项没可做的」就停用它。

出处（CourseCrack 第二轮）：纯 Web 题却连续几轮拉起二进制专项御主，
它每次诚实回答"简报里没有可执行文件/指令流/opcode"，那几轮监督全部空转。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import role_fit as rf  # noqa: E402

REFUSAL = ('{"diagnosis": "简报只提供 HTTP 事实，没有可执行文件、指令流、opcode，'
           '本专项不下发方案。", "stall": "method", "hold": false}')


def test_refusal_markers_are_recognised():
    assert rf.looks_like_refusal(REFUSAL) is True
    assert rf.looks_like_refusal("本专项继续绑定 Web 抽取只会重复空转") is True
    assert rf.looks_like_refusal("") is False
    assert rf.looks_like_refusal('{"next_plan": "打 /api/user/profile/v2 批量赋值"}') is False


def test_two_refusals_disabled_the_role():
    rf.reset()
    assert rf.observe("p1", "binary", REFUSAL, usable=True) == ""
    assert rf.disabled("p1", "binary") is False
    note = rf.observe("p1", "binary", REFUSAL, usable=True)
    assert "连续 2 次" in note and "停用" in note
    assert rf.disabled("p1", "binary") is True
    assert rf.state("p1")["off"] == ["binary"]


def test_a_usable_plan_resets_the_streak():
    rf.reset()
    rf.observe("p1", "binary", REFUSAL, usable=True)
    rf.observe("p1", "binary", '{"next_plan": "逆向 main 函数"}', usable=True)
    rf.observe("p1", "binary", REFUSAL, usable=True)
    assert rf.disabled("p1", "binary") is False      # 中间干过活，不算连续


def test_usable_false_still_counts_as_refusal():
    rf.reset()
    rf.observe("p1", "binary", REFUSAL, usable=False)
    assert "停用" in rf.observe("p1", "binary", REFUSAL, usable=False)


def test_disabled_role_is_silent_afterwards():
    rf.reset()
    rf.observe("p1", "binary", REFUSAL)
    rf.observe("p1", "binary", REFUSAL)
    assert rf.observe("p1", "binary", REFUSAL) == ""   # 已经关了，不再刷屏


def test_other_projects_and_roles_are_untouched():
    rf.reset()
    rf.observe("p1", "binary", REFUSAL)
    rf.observe("p1", "binary", REFUSAL)
    assert rf.disabled("p2", "binary") is False
    assert rf.disabled("p1", "generic") is False


def test_supervise_checks_role_fit_before_and_after_the_consult():
    src = (REPO / "backend/ctfagent/engine/supervise.py").read_text(encoding="utf-8")
    i = src.index("_rf.disabled(self.project_id, \"binary\")")
    assert "_binary = False" in src[i:i + 200]
    j = src.index("_rf.observe(")
    assert '"binary" if _binary else "generic"' in src[j:j + 300]
    assert 'await emit(self.project_id, "log"' in src[j:j + 500]
