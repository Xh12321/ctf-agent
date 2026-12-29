"""动作口续跑（2026-12-24）：上一回合「调用发出、结果没回来」时，下一回合先重放它。

素材：T-Vuls 2026-12-08 那一轮 96 份 self-log —— **21 份会话有一发调用没结果**
（其中 18 份最后一条就是 `tool_call`），12 份有 >180s 静默尾巴，合计 111.5 分钟。

最贵的一例 004：worker 写好 `diagfuzz.py`、13:59:26 发出 fuzz，整题静默 527s 后结束；
那是随附满分参照解里 004 的制胜一步（`/api/diag?path=/FUZZ` → `/api/flag`、`/api/render` → SSTI）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import tail_resume as tr  # noqa: E402


def _call(name="run_cmd", command="python3 diagfuzz.py", at="2026-12-08T13:59:26Z"):
    return {"kind": "tool_call", "name": name, "args": {"command": command}, "at": at}


def _res(name="run_cmd", at="2026-12-08T13:59:30Z", text="ok"):
    return {"kind": "tool_result", "name": name, "text": text, "at": at}


# ---------------------------------------------------------------- 1) 判定

def test_pending_call_is_detected():
    v = tr.verdict([_call()], "2026-12-08T14:08:13Z")
    assert v["reason"] == "pending_call"
    assert v["pending"]["name"] == "run_cmd"
    assert v["pending"]["args"]["command"] == "python3 diagfuzz.py"
    assert v["silence"] == 527.0          # 004 那次的真数


def test_normal_turn_is_silent():
    assert tr.verdict([_call(), _res()], "2026-12-08T13:59:35Z")["reason"] == ""
    assert tr.line(tr.verdict([_call(), _res()], "2026-12-08T13:59:35Z")) == ""


def test_result_came_back_but_turn_idled():
    v = tr.verdict([_call(), _res()], "2026-12-08T14:09:00Z")
    assert v["reason"] == "silent_tail"
    assert v["silence"] >= 180
    assert "静默" in tr.line(v)
    # 没到阈值就不啰嗦
    assert tr.verdict([_call(), _res()], "2026-12-08T14:00:30Z")["reason"] == ""


def test_last_unanswered_call_wins():
    early = _call("read_file", "BRIEF.md", at="2026-12-08T13:58:27Z")
    v = tr.verdict([early, _call("run_cmd", "python3 diagfuzz.py"), _res()], None)
    assert v["reason"] == "pending_call"
    assert v["pending"]["name"] == "run_cmd"      # 取最近那一发，不是最早
    assert v["pending"]["unanswered"] == 1


def test_nested_call_without_result_after_a_result_still_flags():
    """6053954 的形状：run_cmd + report_shell 同时发出，只回了 run_cmd。"""
    a = {"kind": "tool_call", "name": "run_cmd", "args": {"command": "ping -c1 127.0.0.1"}, "at": "2026-12-08T14:30:53Z"}
    b = {"kind": "tool_call", "name": "report_shell", "args": {}, "at": "2026-12-08T14:30:53Z"}
    r = _res(at="2026-12-08T14:31:01Z")
    v = tr.verdict([a, b, r], "2026-12-08T14:51:25Z")
    assert v["reason"] == "pending_call"
    assert v["pending"]["unanswered"] == 1


# ---------------------------------------------------------------- 2) 输出形状

def test_line_says_replay_verbatim_and_is_one_line():
    text = tr.line(tr.verdict([_call()], "2026-12-08T14:08:13Z"))
    assert "\n" not in text
    assert "原样重放" in text and "run_cmd" in text
    assert "python3 diagfuzz.py" in text
    assert len(text) < 300


def test_long_command_is_trimmed_not_dropped():
    long_cmd = "python3 - <<'EOF'\nimport json\n" + "x" * 400
    text = tr.line(tr.verdict([_call(command=long_cmd)], None))
    assert "…" in text and len(text) < 300


def test_steps_or_items_both_accepted():
    steps = [{"items": [_call()], "captured_at": "2026-12-08T13:59:26Z"}]
    items = [_call()]
    assert tr.pending_call(steps) == tr.pending_call(items)
    assert tr.verdict(steps)["reason"] == "pending_call"


def test_empty_input_is_silent():
    assert tr.verdict([])["reason"] == ""
    assert tr.pending_call([]) is None
    assert tr.silent_tail([], None) == 0.0
