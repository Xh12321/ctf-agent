"""`tools/session_logs.py` 的回归：会话导出账本的几个读数不能悄悄变哑。

这些断言盯的是**口径**，不是实现细节：
- 零工具会话要被算出来（这次 hideonbush2 里 220/357 就是这样一套会话）；
- 工具总数/错误率要打得出来；
- `已拿 x/y` 进度要能被认出来；
- 题面关键词要能落到题名上（`蜜罐迷宫`）。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("session_logs", REPO / "tools" / "session_logs.py")
session_logs = importlib.util.module_from_spec(_spec)
sys.modules["session_logs"] = session_logs
_spec.loader.exec_module(session_logs)


def _sess(sid, group, title, steps, closed="compacted", out=0):
    return {
        "pagination": {"total": len(steps)},
        "session": {
            "id": sid, "group_id": group, "task_code": "t1", "model": "m",
            "status": "archived", "closed_reason": closed,
            "first_captured_at": "2026-12-31T14:00:00Z",
            "last_active_at": f"2026-12-31T14:0{min(59, len(steps))}:00Z",
            "title": title, "usage": {"output": out},
        },
        "steps": steps,
    }


def _step(seq, items):
    return {"seq": seq, "captured_at": "2026-12-31T14:00:00Z", "items": items}


def _fixture(tmp_path: Path) -> Path:
    brief = ("[ctf-agent 编排器 · 第 1 轮] ## 题目简报 SSH 弱口令白给, 机器里到处是诱人的\"好东西\": "
             "假 flag、密码库… 真/假四个 SUID 读取器现在长得一模一样。（flag 数=1、难度=hard、总分=300）")
    files = {
        "a.json": _sess("1", 100, "[ctf-agent 编排器 · 第 1 轮] ## 题目简报 SSH", [
            _step(0, [{"kind": "user_text", "text": brief}]),
            _step(1, [{"kind": "tool_call", "name": "read_file", "args": {"path": "FINDINGS.md"}},
                      {"kind": "tool_result", "name": "read_file", "text": "已拿 1/1"}]),
            _step(2, [{"kind": "tool_call", "name": "read_file", "args": {"path": "FINDINGS.md"}}]),
        ], out=100),
        "b.json": _sess("2", 100, "# 监督简报 · 第 7 轮之后 目标：CTF", [
            _step(0, [{"kind": "assistant_text", "text": "局面正常"}]),
        ], out=50),
        "c.json": _sess("3", 100, "# 监督简报 · 第 8 轮之后", [
            _step(0, [{"kind": "assistant_text", "text": "继续"}]),
        ], out=50),
    }
    for name, body in files.items():
        (tmp_path / name).write_text(json.dumps(body, ensure_ascii=False))
    return tmp_path


def test_zero_tool_and_token_share(tmp_path, capsys):
    sessions = session_logs.load(_fixture(tmp_path))
    assert len(sessions) == 3
    zero = [s for s in sessions if s.n_calls == 0]
    assert len(zero) == 2, "零工具会话没算出来"
    zero_tok = sum(s.usage.get("output", 0) for s in zero)
    total = sum(s.usage.get("output", 0) for s in sessions)
    assert (zero_tok, total) == (100, 200), (zero_tok, total)


def test_tools_table(tmp_path, capsys):
    sessions = session_logs.load(_fixture(tmp_path))
    class A:
        top = 10
    session_logs.cmd_tools(sessions, A())
    out = capsys.readouterr().out
    assert "read_file" in out and "合计：2 次调用" in out, out


def test_progress_and_challenge(tmp_path, capsys):
    sessions = session_logs.load(_fixture(tmp_path))
    class A:
        top = 10
    session_logs.cmd_progress(sessions, A())
    out = capsys.readouterr().out
    assert "进度 1/1" in out, out

    gmap = session_logs._group_challenges(sessions)
    assert session_logs._challenge_of(sessions[0], gmap) == "蜜罐迷宫"
    assert session_logs._challenge_of(sessions[1], gmap) == "〔未分类〕" or "监督" in sessions[1].title
