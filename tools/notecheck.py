#!/usr/bin/env python3
"""notecheck.py —— 回合指令里那几条自动提示的小验收（离线、不需要靶场）

为什么要有它：`⏱ 本回合预算`、`⏱ 上一回合停在动作口`、`⚠ 入口集合变了`、`⚠ 造工具不是进度`、
`⚠ 本题已被平台判错` 这些提示都是拼进
**同一段 turn instruction** 的。任何两条说反话、或者三条一起把指令撑爆，模型就会当场卡住。
单元测试各自只验自己那条；这个小工具验"拼起来"的效果：

  1. 用临时 sqlite + 临时工作区造几种局面（造工具、动作口被砍、入口搬家、记账 pending、
     连错两次、回合预算紧…）；
  2. 把五条提示都跑一遍（预算 / 续跑 / 入口漂移 / 造工具成本 / 错旗纪律），打印**原文**和字数；
  3. 断言：互斥组合不出现、每条只出现一次、五条同现时整段 < 1800 字。

用法: python3 tools/notecheck.py [--verbose]
退出码: 0 全通过 / 1 有失败
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))

BUDGET = 1800  # 五条提示拼起来的上限（字）
PID = "p_notecheck_0001"


def _call(tool: str, **args) -> dict:
    return {"tool": tool, "args": args, "ok": True, "exit_code": 0}


class Case:
    """一种局面：往临时库里写事件 + 往临时工作区写入口快照。"""

    def __init__(self, name: str, events: list[tuple[str, dict, float]], accept: list[str],
                 workspace: dict | None = None, forbid: tuple[str, ...] = (),
                 project: dict | None = None, turn_seconds: float = 0.0) -> None:
        self.name = name
        self.events = events
        self.accept = accept
        self.workspace = workspace or {}
        self.forbid = forbid
        self.project = project
        self.turn_seconds = turn_seconds


CASES = [
    Case(
        "动作口被砍（普通命令）",
        [("tool", _call("run_cmd", command="nc -u 10.9.9.1 5353"), 900.0)],
        accept=["⏱"],
    ),
    Case(
        "连续造工具（4 发本地脚本，没有目标事实）",
        [("tool", _call("write_file", path=f"tool{i}.py"), 1200.0 - i) for i in range(4)],
        accept=["造工具不是进度"],
    ),
    Case(
        "入口搬家 + 造工具",
        [("tool", _call("write_file", path=f"t{i}.py"), 1200.0 - i) for i in range(4)],
        accept=["⚠ 入口集合变了", "造工具不是进度"],
        workspace={"entry_addrs.json": {"addrs": ["10.9.9.7:22"]}},
    ),
    Case(
        "被砍的正是本地脚本写入（互斥场景）",
        [*[("tool", _call("write_file", path=f"t{i}.py"), 1200.0 - i) for i in range(3)],
         ("tool", _call("write_file", path="analyze.py", content="x"), 100.0)],
        accept=["造工具不是进度"],
        forbid=["原样重放"],
    ),
    Case(
        "五条同现（预算 + 续跑 + 入口漂移 + 造工具 + 错旗）",
        [*[("tool", _call("write_file", path=f"m{i}.py"), 1200.0 - i) for i in range(4)],
         ("tool", _call("run_cmd", command="nc -u 10.9.9.1 5353"), 30.0)],
        accept=["⏱ 本回合预算", "⚠ 入口集合变了", "造工具不是进度", "独立判据"],
        workspace={"entry_addrs.json": {"addrs": ["10.9.9.7:22"]}},
        project={"id": PID, "config": {"flag_ledger": [
            {"v": "rejected", "surface": "s1", "flag": "flag{a}"},
            {"v": "rejected", "surface": "s2", "flag": "flag{b}"},
        ]}},
        turn_seconds=1500,
    ),
    Case(
        "记账 pending（不应触发重放）",
        [("tool", _call("coverage_mark", key="x", state="tested"), 900.0)],
        accept=[],
        forbid=["⏱"],
    ),
]


async def _run_case(case: Case) -> tuple[bool, list[str]]:
    from ctfagent import db as dbmod
    from ctfagent.engine import loop as L

    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        ws = tmp_p / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        database = dbmod.Database(str(tmp_p / "t.sqlite"))
        old = dbmod.db
        dbmod.db = database
        try:
            await database.connect()
            for kind, payload, age in case.events:
                await database.execute(
                    "INSERT INTO events (project_id, type, payload, ts) VALUES (?,?,?,?)",
                    (PID, kind, json.dumps(payload, ensure_ascii=False), time.time() - age),
                )
            for name, body in case.workspace.items():
                (ws / name).write_text(json.dumps(body), encoding="utf-8")
            L._AUTHOR_NOTE_AT.clear()
            L._FLAG_NOTE_AT.clear()

            tail = await L._tail_resume_note(PID)
            drift = L._entry_drift_note({"target": "10.9.9.1", "ports": [22]}, str(ws))
            author = await L._tooling_cost_note(PID)
            # 第 4、5 条：回合预算（来自墙钟）与错旗纪律（来自 flag_ledger）
            from ctfagent.engine import turn_window as _tw

            budget = _tw.note(case.turn_seconds)
            flag_note = await L._flag_discipline_note(
                PID, case.project or {"id": PID, "config": {}}, gap_sec=0.0)
        finally:
            await database.close()
            dbmod.db = old

    notes = [n for n in (budget, tail, drift, author, flag_note) if n]
    stack = "\n\n".join(notes)
    if len(stack) > BUDGET:
        problems.append(f"整段 {len(stack)} 字 > 上限 {BUDGET}")
    for marker in case.accept:
        if marker not in stack:
            problems.append(f"该出现但没有：{marker}")
    for marker in case.forbid:
        if marker in stack:
            problems.append(f"不该出现但出现了：{marker}")
    for marker in ("⏱ 本回合预算", "⏱ 上一回合停在动作口", "⚠ 入口集合变了", "造工具不是进度", "独立判据"):
        if stack.count(marker) > 1:
            problems.append(f"{marker} 重复 {stack.count(marker)} 次")
    print(f"[{ 'OK ' if not problems else 'FAIL'}] {case.name}  （{len(stack)} 字）")
    for n in notes:
        print("   " + n.replace("\n", " ")[:220])
    for p in problems:
        print(f"   ! {p}")
    return (not problems), problems


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    fails = 0
    for case in CASES:
        ok, _ = await _run_case(case)
        if not ok:
            fails += 1
    print(f"\n{len(CASES) - fails}/{len(CASES)} 通过")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
