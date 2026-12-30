"""小验收：三条新提示同时存在时，会不会互相打架/复读/超预算。

背景：2026-12-30 一口气接了三条回合指令提示（动作口续跑、入口集合漂移、造工具成本）。
它们拼在同一段 instruction 里，任何两条说反话，模型就会当场卡住。这里用**真 sqlite +
真工作区**跑一遍，替真实一轮先验一遍形状：

- 三条该响的时候都响；
- 同一回合里每条只出现一次，拼起来不超过 1,200 字；
- 互相矛盾的组合不出现（"原样重放这一发" vs "别再写本地脚本"）；
- 下一回合不重复说同样的话（去抖真的生效）。
"""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import pytest

from ctfagent.engine import loop as L
from ctfagent.engine import tooling_cost as tc

REPO = Path(__file__).resolve().parents[3]
PID = "p_note_stack_0001"


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _clean_debounce():
    """模块级去抖表是跨回合状态；每个用例从干净的表开始（否则上一个用例会把话吃掉）。"""
    L._AUTHOR_NOTE_AT.clear()
    yield
    L._AUTHOR_NOTE_AT.clear()


class _Env:
    """一个临时 sqlite + 临时工作区，替代真库真盘。"""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from ctfagent import db as dbmod

        self.path = tmp_path / "t.sqlite"
        self.ws = tmp_path / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.database = dbmod.Database(str(self.path))
        monkeypatch.setattr(dbmod, "db", self.database)
        self._monkeypatch = monkeypatch

    def __enter__(self):
        _run(self.database.connect())
        return self

    def __exit__(self, *exc):
        _run(self.database.close())
        return False

    def event(self, kind: str, payload: dict, *, age: float = 0.0) -> None:
        """写一条事件；age = 多少秒以前。"""
        _run(self.database.execute(
            "INSERT INTO events (project_id, type, payload, ts) VALUES (?,?,?,?)",
            (PID, kind, json.dumps(payload, ensure_ascii=False), time.time() - age),
        ))


def _call(tool: str, **args) -> dict:
    return {"tool": tool, "args": args, "ok": True, "exit_code": 0}


def _cfg(tmp_path: Path) -> dict:
    return {"target": "10.9.9.1", "ports": [22], "config": {}}


def test_three_notes_coexist_and_stay_within_budget(tmp_path, monkeypatch):
    with _Env(tmp_path, monkeypatch) as env:
        # ① 造工具：连续 4 发写本地脚本，没有任何对目标的事实
        for i in range(4):
            env.event("tool", _call("write_file", path=f"tool{i}.py"), age=120 - i)
        # ② 动作口：最后一发 run_cmd 没有结果（被砍）
        env.event("tool", _call("run_cmd", command="nc -u 10.9.9.1 5353"), age=90)
        # ③ 入口漂移：工作区里记着旧入口
        (env.ws / "entry_addrs.json").write_text(json.dumps({"addrs": ["10.9.9.7:22"]}))

        tail = _run(L._tail_resume_note(PID))
        drift = L._entry_drift_note(_cfg(tmp_path), str(env.ws))
        author = _run(L._tooling_cost_note(PID))

        assert tail, "被砍的动作口应当给一句续跑提示"
        assert drift, "入口集合变了应当给一句"
        assert author, "连续造工具应当给一句"

        stack = "\n\n".join([author, drift, tail])
        assert len(stack) < 1200, f"三条拼起来太长：{len(stack)} 字"
        # 每条只说一次
        for marker in ("⏱", "⚠ 入口集合变了", "造工具不是进度"):
            assert stack.count(marker) == 1, marker


def test_replay_and_stop_building_tools_never_both_fire(tmp_path, monkeypatch):
    """pending 是一条本地脚本写入 + 最近连续造工具 → 只留"别造工具"，不留"原样重放"。"""
    with _Env(tmp_path, monkeypatch) as env:
        for i in range(3):
            env.event("tool", _call("write_file", path=f"tool{i}.py"), age=200 - i)
        env.event("tool", _call("write_file", path="analyze.py", content="x"), age=100)

        tail = _run(L._tail_resume_note(PID))
        author = _run(L._tooling_cost_note(PID))

        assert author, "连续第 4 发写脚本应当提醒"
        assert "原样重放" not in tail
        assert tc.streak([
            {"kind": "tool_call", "name": "write_file", "args": {"path": "analyze.py"}}
        ]) == 1  # 单发本身不算连串（判据在 loop 侧用整段事件算）


def test_notes_do_not_repeat_on_the_next_turn(tmp_path, monkeypatch):
    with _Env(tmp_path, monkeypatch) as env:
        for i in range(4):
            env.event("tool", _call("write_file", path=f"t{i}.py"), age=120 - i)
        (env.ws / "entry_addrs.json").write_text(json.dumps({"addrs": ["10.9.9.7:22"]}))

        first = (_run(L._tooling_cost_note(PID)), L._entry_drift_note(_cfg(tmp_path), str(env.ws)))
        assert first[0] and first[1]

        # 同一条状态再问一遍：造工具（10 分钟去抖）与入口漂移（快照已推进）都该闭嘴
        again = (_run(L._tooling_cost_note(PID)), L._entry_drift_note(_cfg(tmp_path), str(env.ws)))
        assert again == ("", "")


def test_bookkeeping_pending_is_still_filtered(tmp_path, monkeypatch):
    """既有口径不能回归：记账类 pending 不触发"重放"。"""
    with _Env(tmp_path, monkeypatch) as env:
        env.event("tool", _call("coverage_mark", key="x", state="tested"), age=120)
        assert _run(L._tail_resume_note(PID)) == ""


def test_stack_wiring_order_puts_the_newest_advice_on_top():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("_tail_note = await _tail_resume_note")
    block = src[i:i + 2200]
    a = block.index("_drift_note = _entry_drift_note")
    b = block.index("_author_note = await _tooling_cost_note")
    assert a < b, "入口漂移先接线、造工具后接线（后者拼在最上面，是当下最该看的一句）"


def test_five_notes_coexist_within_budget(tmp_path, monkeypatch):
    """五条同现：预算 / 续跑 / 入口漂移 / 造工具成本 / 错旗纪律。"""
    from ctfagent.engine import turn_window

    L._FLAG_NOTE_AT.clear()
    project = {"id": PID, "config": {"flag_ledger": [
        {"v": "rejected", "surface": "s1", "flag": "flag{a}"},
        {"v": "rejected", "surface": "s2", "flag": "flag{b}"},
    ]}}
    with _Env(tmp_path, monkeypatch) as env:
        for i in range(4):
            env.event("tool", _call("write_file", path=f"m{i}.py"), age=120 - i)
        # 命令与上一个用例不同：续跑提示的内容不同，才不会被 broadcast 的去重指针替代
        env.event("tool", _call("run_cmd", command="python3 probe.py --once"), age=64)
        (env.ws / "entry_addrs.json").write_text(json.dumps({"addrs": ["10.9.9.7:22"]}))

        budget = turn_window.note(1500)
        tail = _run(L._tail_resume_note(PID))
        drift = L._entry_drift_note(_cfg(tmp_path), str(env.ws))
        author = _run(L._tooling_cost_note(PID))
        flag_note = _run(L._flag_discipline_note(PID, project, gap_sec=0.0))

        notes = [n for n in (budget, tail, drift, author, flag_note) if n]
        assert len(notes) == 5, [n[:20] for n in notes]
        stack = "\n\n".join(notes)
        assert len(stack) < 1800, f"五条拼起来 {len(stack)} 字，超上限"
        for marker in ("⏱ 本回合预算", "⏱ 上一回合停在动作口", "⚠ 入口集合变了",
                       "造工具不是进度", "独立判据"):
            assert stack.count(marker) == 1, f"{marker} | [{stack}]"
