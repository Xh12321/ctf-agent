"""造工具成本：只看动作形状（写了几个本地脚本、有没有带回目标事实）。"""
from __future__ import annotations

from pathlib import Path

from ctfagent.engine import tooling_cost as tc

REPO = Path(__file__).resolve().parents[3]


def _write(path):
    return {"kind": "tool_call", "name": "write_file", "args": {"path": path, "content": "x"}}


def _edit(path):
    return {"kind": "tool_call", "name": "edit_file", "args": {"path": path}}


def _result():
    return {"kind": "tool_result", "name": "", "args": {}}


def _cmd(command):
    return {"kind": "tool_call", "name": "run_cmd", "args": {"command": command}}


def test_authoring_needs_write_tool_and_source_extension():
    assert tc.is_authoring("write_file", {"path": "sbx_init.c"})
    assert tc.is_authoring("edit_file", {"path": "work/analyze.py"})
    assert not tc.is_authoring("write_file", {"path": "FINDINGS.md"})   # 台账不算造工具
    assert not tc.is_authoring("run_cmd", {"command": "echo hi > a.py"})


def test_fact_tools_and_target_commands_break_the_streak():
    for name in ("add_node", "entry_probe", "http_request", "coverage_mark", "report_finding"):
        assert tc.is_fact(name, {})
    assert tc.is_fact("run_cmd", {"command": "curl -s http://10.0.0.5:8080/"})
    assert tc.is_fact("run_cmd", {"command": "sshpass -p x ssh player@target:22 id"})
    assert not tc.is_fact("run_cmd", {"command": "python3 build_tool.py"})


def test_streak_counts_only_trailing_authoring_calls():
    items = [
        _cmd("curl http://10.0.0.5/"),
        _write("sbx_init.c"), _result(),
        _edit("sbx_init.c"), _result(),
        _write("analyze.py"), _result(),
        _edit("analyze.py"), _result(),
    ]
    assert tc.streak(items) == 4
    assert "造工具不是进度" in tc.evaluate(items)


def test_streak_is_broken_by_a_real_fact():
    items = [
        _write("a.py"), _result(),
        _write("b.py"), _result(),
        _write("c.py"), _result(),
        _write("d.py"), _result(),
        {"kind": "tool_call", "name": "add_node", "args": {}}, _result(),
        _write("e.py"), _result(),
    ]
    assert tc.streak(items) == 1
    assert tc.evaluate(items) == ""


def test_streak_ignores_write_to_notes_then_scripts_do_not_count():
    items = [
        _write("FINDINGS.md"), _result(),
        _write("notes.txt"), _result(),
        _write("plan.json"), _result(),
        _write("x.py"), _result(),
    ]
    assert tc.streak(items) == 1


def test_below_threshold_is_silent():
    items = [_write("a.py"), _write("b.py"), _write("c.py")]
    assert tc.evaluate(items) == ""
    assert tc.line(0) == ""


def test_line_asks_for_the_cheaper_judgement_first():
    text = tc.line(5)
    assert "最近 5 发" in text
    assert "更便宜的判据" in text and "strace" in text
    assert "它要回答的问题是什么" in text


def test_wiring_injects_the_note_and_debounces():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_author_note = await _tooling_cost_note(project_id)" in src
    assert "instruction = f\"{_hint_mark(project_id, 'tooling-cost', _author_note)}" in src
    i = src.index("async def _tooling_cost_note")
    block = src[i:i + 2400]
    assert "gap_sec" in block and "_AUTHOR_NOTE_AT[pid] = now" in block
