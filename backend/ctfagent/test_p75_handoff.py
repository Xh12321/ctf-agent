"""P75 交接：让槽/轮换之后，下一片要能"接着打"而不是"重新摸"。

为什么值得防回归：
我们原来的让槽只做到"切题"——图里只有结论，没有"做到哪、怎么回到那个位置、
别再做哪条"。rui-ctf-agent 的做法是每片结束必留一份交接（现状/恢复/下一步/死路），
模型没写就由代码按执行轨迹生成（`views.auto_handoff`）。依据 Folio 2611.16627、
Switch-SWE 2611.02017（在未完成任务间切换平均掉 11.5 个百分点）。

本文件钉四件事：
1. `collect()` 能从 events 现算出四段（恢复步骤 / 已确认 / 下一步 / 死路）；
2. 模型亲笔写的 `handoff` 事件优先当"现状"正文；
3. 只在第 1~2 回合注入（长跑反复灌旧现场是纯噪声）；
4. 超长会截断，但四段都在、恢复步骤照抄能跑。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402

PID = "p75_handoff"

# 共用一个事件循环（aiosqlite 连接绑在创建它的循环上，同 test_p74_*）
_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="session", autouse=True)
def _close_loop_at_end():
    yield
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    d = db_mod.Database(str(tmp_path / "t.db"))
    _run(d.connect())
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


def _project(d, pid: str = PID):
    _run(d.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status,"
        " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (pid, pid, "single", None, None, "{}", "{}", "idle", 1.0, 1.0)))


def _run_row(d, rid: str, *, ended: float | None, status: str = "stopped",
             turns: int = 3, summary: str = "把 SQLi 打通了，还没读到旗", goal: int = 0,
             started: float = 100.0):
    _run(d.execute(
        "INSERT INTO runs(id, project_id, status, goal_reached, turns, summary,"
        " started_at, ended_at) VALUES(?,?,?,?,?,?,?,?)",
        (rid, PID, status, goal, turns, summary, started, ended)))


def _event(d, typ: str, payload: dict, rid: str):
    _run(d.execute(
        "INSERT INTO events(project_id, run_id, ts, type, payload) VALUES(?,?,?,?,?)",
        (PID, rid, 1.0, typ, json.dumps(payload))))


def _seed_prev(d, rid: str = "run_prev"):
    _run_row(d, rid, ended=200.0)
    _event(d, "tool", {"tool": "run_cmd", "command": "sqlmap -u 'http://t/?q=1' --batch"}, rid)
    _event(d, "tool", {"tool": "http_request", "method": "POST",
                       "url": "http://t/api/search?q=1"}, rid)
    _event(d, "node", {"key": "vuln:sqli", "type": "vuln", "title": "搜索接口 SQL 注入"}, rid)
    _event(d, "node", {"key": "cred:db", "type": "credential", "title": "db 口令 hunter2"}, rid)
    _event(d, "intent", {"description": "用 UNION 读 flag 表", "status": "open"}, rid)
    _event(d, "intent", {"description": "试目录爆破找备份", "status": "disproved"}, rid)


# ---------------------------------------------------------------------------
# 1. 从事件现算四段
# ---------------------------------------------------------------------------


def test_collect_builds_all_sections(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _seed_prev(tmpdb)
    parts = _run(H.collect(PID, "run_prev"))
    assert any("sqlmap" in x for x in parts["resume"])
    assert any(x.startswith("curl ") and "api/search" in x for x in parts["resume"])
    assert any("SQL 注入" in x for x in parts["facts"])
    assert any("UNION" in x for x in parts["next"])
    assert any("目录爆破" in x for x in parts["dead"])
    assert parts["model_text"] == ""


def test_render_has_four_sections(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _seed_prev(tmpdb)
    parts = _run(H.collect(PID, "run_prev"))
    text = H.render(parts, status="stopped，3 轮", summary="打通 SQLi 未拿旗")
    for kw in ("现状", "已确认", "恢复步骤", "下一步", "死路"):
        assert kw in text, kw
    assert "sqlmap" in text and "UNION" in text


def test_model_handoff_takes_precedence(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _seed_prev(tmpdb)
    _event(tmpdb, "handoff", {"text": "我自己的交接：注入点已知，下一步读 flag 表"}, "run_prev")
    parts = _run(H.collect(PID, "run_prev"))
    assert "我自己的交接" in parts["model_text"]
    text = H.render(parts, status="stopped")
    assert "含模型亲笔" in text and "我自己的交接" in text


def test_render_empty_when_nothing_collected(tmpdb):
    from backend.ctfagent import handoff as H

    assert H.render({"resume": [], "facts": [], "next": [], "dead": []}) == ""


# ---------------------------------------------------------------------------
# 2. 注入时机
# ---------------------------------------------------------------------------


def test_note_only_on_first_turns(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _seed_prev(tmpdb)
    _run_row(tmpdb, "run_cur", ended=None, status="running")
    first = _run(H.note_for_instruction(PID, "run_cur", turn=0))
    assert "上一片交接" in first and "sqlmap" in first
    assert _run(H.note_for_instruction(PID, "run_cur", turn=1)) == first
    assert _run(H.note_for_instruction(PID, "run_cur", turn=2)) == "", (
        "长跑每回合都灌旧现场是纯噪声"
    )


def test_no_previous_run_means_no_note(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _run_row(tmpdb, "run_cur", ended=None, status="running")
    assert _run(H.note_for_instruction(PID, "run_cur", turn=0)) == ""


def test_previous_run_ignores_current(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _run_row(tmpdb, "run_cur", ended=None, status="running", started=300.0)
    assert _run(H.previous_run(PID, "run_cur")) is None


def test_note_is_length_bounded(tmpdb):
    from backend.ctfagent import handoff as H

    _project(tmpdb)
    _run_row(tmpdb, "run_prev", ended=200.0)
    for i in range(30):
        _event(tmpdb, "tool", {"tool": "run_cmd", "command": f"echo step-{i} " + "x" * 80},
               "run_prev")
    _run_row(tmpdb, "run_cur", ended=None, status="running")
    note = _run(H.note_for_instruction(PID, "run_cur", turn=0, max_chars=600))
    assert len(note) < 900
    assert "截断" in note


# ---------------------------------------------------------------------------
# 3. 模型可主动写交接
# ---------------------------------------------------------------------------


def test_write_handoff_tool_registered():
    from backend.ctfagent.agents import tools as T

    assert "write_handoff" in T.tool_names()
    names = [t._ctfagent_name for t in T.build_ctfagent_tools(_ctx_for_tools())]
    assert "write_handoff" in names, "定义在 tool_names 里但没注册进实际工具表（P70 那类坑）"


def _ctx_for_tools():
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(project_id=PID, workspace_dir="", loot_dir="", scope=scope,
                       guard=Guard(scope))
    ctx.project = {"id": PID, "config": {}}
    ctx.objective = "flag"
    return ctx


def test_loop_hook_injects_and_logs(tmpdb):
    """接线验证：loop._handoff_note 真的把交接拼进去，并留下一条 log。

    端到端那轮（slots=1、10 分钟）没排出第二轮，所以"上一片交接"在真实 run 里
    没被触发；这里直接把 loop 的钩子调一次，钉住"钩子确实会注入 + 会记日志"。
    """
    from backend.ctfagent.engine import loop as loop_mod

    _project(tmpdb)
    _seed_prev(tmpdb)
    _run_row(tmpdb, "run_cur", ended=None, status="running", started=300.0)
    text = _run(loop_mod._handoff_note(PID, "run_cur", 0))
    assert "上一片交接" in text and "sqlmap" in text
    logs = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='log'", (PID,)))
    assert any("已注入上一片交接" in (r["payload"] or "") for r in logs), logs
    # 本片第 3 回合起不再注入（避免长跑反复灌旧现场）
    assert _run(loop_mod._handoff_note(PID, "run_cur", 2, 0)) == ""
    # 续跑时全局 turn 是从猎程恢复的（可能是 3、5…），要看"本片走过几回合"：
    assert "上一片交接" in _run(loop_mod._handoff_note(PID, "run_cur", 4, 3)), (
        "续跑的 turn 不为 0，按全局 turn 判断会永远不注入（真实 run 里踩过）"
    )
    assert _run(loop_mod._handoff_note(PID, "run_cur", 4, 0)) == ""
