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


# ---------------------------------------------------------------- 5) 被砍断（剪枝：结果回来了，但回的是超时）

def _to(name="run_cmd", at="2026-12-08T14:09:30Z", text="", reason="", exit_code=-1):
    # 执行器的超时/硬限路径：exit_code=-1 + stderr "timeout after Ns … process group killed"
    return {"kind": "tool_result", "name": name, "text": text, "reason": reason,
            "exit_code": exit_code, "at": at}


def test_cut_mid_action_is_detected_when_the_result_says_timeout():
    v = tr.verdict([_call(), _to()])
    assert v["reason"] == "cut_mid_action"
    assert v["pending"]["error"] == "killed(exit=-1)"
    line = tr.line(v)
    assert "干到一半被砍断" in line and "不是它本身失败" in line
    assert "降超时/分片" in line


def test_ordinary_failure_is_not_a_cut():
    refused = _to(text="curl: (7) Failed to connect to 10.0.181.144 port 80", exit_code=7)
    v = tr.verdict([_call(), refused])
    assert v["reason"] == ""          # 连不上是要换手法，不是要重放
    assert tr.line(v) == ""


def test_text_alone_is_never_a_cut():
    """目标慢（curl timed out）或模型自己设的 `timeout 15s`（exit 124）都不是"回合被砍"：
    那种要换手法/调参数，误报一次就要把整段推理重做。"""
    for text, code in (("curl: (28) Operation timed out", 28),
                       ("Command timed out after 600s", 124),
                       ("进程组已结束", 0),
                       ("SIGKILL", 0)):
        assert tr.verdict([_call(), _to(text=text, exit_code=code)])["reason"] == "", text


def test_executor_kill_is_a_cut_however_the_text_reads():
    for text in ("", "timeout after 600s (wall-clock hard limit: activity cannot extend it; "
                     "process group killed)"):
        assert tr.verdict([_call(), _to(text=text)])["reason"] == "cut_mid_action", text
    assert tr.verdict([_call(), _to(exit_code=0, reason="no_activity")])["reason"] == "cut_mid_action"


def test_forced_close_counts_even_without_error_text():
    ok = _res(text="200 OK")
    v = tr.verdict([_call(), ok], forced=True)
    assert v["reason"] == "cut_mid_action"
    assert v["pending"]["error"] == "forced_close"


def test_forced_close_with_no_action_is_not_a_cut():
    assert tr.verdict([], forced=True)["reason"] == ""


def test_pending_call_still_wins_over_cut():
    # 有调用没结果 → 仍然是 pending_call（更具体），不要被 cut 抢走
    two_calls_one_result = [_call(), _call(command="python3 -c 'print(1)'"), _to()]
    assert tr.verdict(two_calls_one_result)["reason"] == "pending_call"


def test_loop_passes_forced_close_into_the_verdict():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("async def _tail_resume_note")
    block = src[i:i + 4200]
    assert "'turn_stat'" in block                    # SQL 里要读 turn_stat
    assert "tail_resume.verdict(items, forced=forced)" in block
    assert 'rows[0].get("type")' in block            # 旧回合的 forced 不能沿用


# ---------------------------------------------------------------- 6) 记账类调用不该触发"重放"

def test_bookkeeping_tools_are_recognised():
    for name in ("coverage_mark", "add_node", "note", "kb_search", "intel_read",
                 "resolve_intent", "submit_methods", "lease_workspace"):
        assert tr.is_bookkeeping(name), name
    for name in ("run_cmd", "http_request", "interactive_session", "entry_probe", ""):
        assert not tr.is_bookkeeping(name), name


def test_pending_bookkeeping_call_still_reports_pending_but_wiring_filters_it():
    """`verdict` 仍如实报 pending（它是形状判定）；**过滤是接线侧的策略**。

    2026-12-29 hideonbush 那轮唯一一次 `⏱ 上一回合停在动作口` 的 pending 是 `coverage_mark`，
    提示让模型先重放一个记账调用 —— 白占一行。loop 侧因此把记账类统一压掉。
    """
    v = tr.verdict([{"kind": "tool_call", "name": "coverage_mark", "args": {}}])
    assert v["reason"] == "pending_call"
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("async def _tail_resume_note")
    block = src[i:i + 5200]
    assert "is_bookkeeping(_pend_name)" in block
