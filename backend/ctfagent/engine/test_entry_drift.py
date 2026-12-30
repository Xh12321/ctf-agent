"""入口集合漂移：只看 host:port 集合的变化，与具体题目无关。"""
from __future__ import annotations

import json
from pathlib import Path

from ctfagent.engine import entry_drift as ed

REPO = Path(__file__).resolve().parents[3]


def test_norm_lowercases_dedupes_and_strips_port_zeros():
    assert ed.norm([" 10.0.0.5:080 ", "10.0.0.5:80", "", None, "A.B:22"]) == [
        "10.0.0.5:80", "a.b:22",
    ]


def test_diff_reports_added_and_dropped_in_order():
    d = ed.diff(["a:22", "b:80"], ["b:80", "c:22"])
    assert d == {"added": ["c:22"], "dropped": ["a:22"]}
    assert ed.changed(d) is True


def test_diff_of_identical_sets_is_empty():
    d = ed.diff(["a:22"], ["A:22"])
    assert ed.changed(d) is False
    assert ed.line(d) == ""


def test_line_says_old_address_is_stale_when_entry_moved():
    text = ed.line({"added": ["10.0.0.9:22"], "dropped": ["10.0.0.7:22"]})
    assert text.startswith("⚠ 入口集合变了")
    assert "10.0.0.9:22" in text and "10.0.0.7:22" in text
    # 关键语义：旧地址作废、旧结论按 stale、先在新地址取指纹、别反复重探
    assert "stale" in text and "指纹" in text and "重探" in text


def test_line_for_added_only_says_old_still_valid():
    text = ed.line({"added": ["10.0.0.9:22"], "dropped": []})
    assert "旧入口仍有效" in text
    assert "stale" not in text


def test_line_for_dropped_only_says_stop_hitting_it():
    text = ed.line({"added": [], "dropped": ["10.0.0.7:80"]})
    assert "不要再打" in text and "越界" in text


def test_note_is_silent_on_first_sight_then_speaks_once(tmp_path):
    ws = str(tmp_path)
    # 第一次：只落快照，不制造假警报
    assert ed.note(ws, ["10.0.0.7:22"]) == ""
    assert json.loads((tmp_path / ed.STORE_NAME).read_text())["addrs"] == ["10.0.0.7:22"]
    # 没变化：继续安静
    assert ed.note(ws, ["10.0.0.7:22"]) == ""
    # 变了：说一次
    first = ed.note(ws, ["10.0.0.9:22"])
    assert "10.0.0.9:22" in first and "10.0.0.7:22" in first
    # 同一次变更不复读
    assert ed.note(ws, ["10.0.0.9:22"]) == ""


def test_note_ignores_empty_platform_list_without_losing_snapshot(tmp_path):
    ws = str(tmp_path)
    ed.note(ws, ["10.0.0.7:22"])
    assert ed.note(ws, []) == ""                     # 平台偶发没给入口：不说话
    assert ed.load(ws) == ["10.0.0.7:22"]            # 也不该把记忆抹掉
    assert "10.0.0.9:22" in ed.note(ws, ["10.0.0.9:22"])


def test_note_survives_unwritable_workspace():
    # 工作区不可写时不许抛异常：这条提示是锦上添花，不能影响回合
    assert ed.note("/proc/definitely/not/writable", ["10.0.0.7:22"]) == ""


def test_wiring_puts_the_note_into_the_turn_instruction():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_entry_drift_note(" in src
    i = src.index("def _entry_drift_note")
    block = src[i:i + 900]
    assert "project_entry_addrs" in block and "entry_drift.note" in block
    # 接线点：与 tail_resume 的续跑提示同一处，拼进 instruction
    j = src.index("_tail_note = await _tail_resume_note")
    assert "_drift_note = _entry_drift_note(" in src[j:j + 1200]
    assert "instruction = f\"{_hint_mark(project_id, 'entry-drift', _drift_note)}" in src[j:j + 1400]
