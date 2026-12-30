"""给槽：按**饿度**叫号，不按"最近一次被标成 queued 的时刻"。

## 为什么（真平台那轮）

纯 FIFO 靠 `queued_at`，而它每次状态迁移都会重置：一道题跑到一半被判成僵尸
（`status=running` 但没有句柄），救援把它改回排队时，它带着**全新的排队时刻**回到队尾，
排在所有刚导入的题后面 —— 那道题 **14 分钟后再没回合**，而它比队里任何一道都早。

## 口径

饿度 = `waited_total`（累计排队过的时间，离开排队时累加）+ `now - first_queued_at`（本轮已等）。
大的先拿槽。于是"反复排队但始终没拿到槽"的题迟早压过刚进队的题；真跑过的题不会永久插队
（它只累计自己真的在排队的时间）。

断言：FIFO 退化（无新列时行为不变）、饿度累加、跨轮不插队、空/坏数据不抛、三处接线。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import queue_order as qo  # noqa: E402


def test_fifo_when_there_is_no_new_bookkeeping():
    """老库/没盖戳时，行为必须与原来的 FIFO 一模一样。"""
    rows = [{"id": "b", "queued_at": 200.0}, {"id": "a", "queued_at": 100.0}]
    assert qo.pick_next(rows, now=300.0) == "a"


def test_accumulated_wait_beats_a_fresh_arrival():
    """被救活/反复排队的题：本轮到得晚，但累计等得久 → 先拿槽。"""
    rows = [
        {"id": "fresh", "first_queued_at": 1000.0},
        {"id": "starved", "first_queued_at": 990.0, "waited_total": 600.0},
    ]
    assert qo.pick_next(rows, now=1010.0) == "starved"


def test_hunger_is_total_plus_current_round():
    row = {"id": "a", "waited_total": 300.0, "first_queued_at": 1000.0}
    assert qo.hunger(row, now=1060.0) == pytest.approx(360.0)
    assert qo.hunger({"id": "b"}, now=1060.0) == 0.0
    assert qo.hunger(None, now=1060.0) == 0.0


def test_same_hunger_falls_back_to_who_waited_since_earlier():
    rows = [
        {"id": "b", "first_queued_at": 900.0, "waited_total": 100.0},
        {"id": "a", "first_queued_at": 800.0, "waited_total": 200.0},
    ]
    # 两条饿度都是 1000-ish，先轮到本轮等得更早的 a
    assert qo.pick_next(rows, now=1000.0) == "a"


def test_a_project_that_already_ran_does_not_jump_forever():
    """真跑过一轮的题：本轮排队从拿到槽之后重新算，不会永久插队。"""
    rows = [
        {"id": "veteran", "first_queued_at": 1000.0, "waited_total": 0.0},
        {"id": "waiting", "first_queued_at": 900.0, "waited_total": 0.0},
    ]
    assert qo.pick_next(rows, now=1010.0) == "waiting"


def test_prefer_only_wins_when_it_really_is_first():
    rows = [{"id": "a", "queued_at": 1.0}, {"id": "b", "queued_at": 2.0}]
    assert qo.pick_next(rows, now=3.0, prefer="a") == "a"
    assert qo.pick_next(rows, now=3.0, prefer="b") == "a"


def test_empty_and_broken_input_is_noise_free():
    assert qo.pick_next([]) == "" and qo.pick_next(None) == ""
    assert qo.pick_next([{}, {"id": ""}, "x"]) == ""
    assert qo.wait_since({"queued_at": "abc"}) == float("inf")
    assert qo.hunger({"waited_total": "abc", "first_queued_at": None}, now=10.0) == 0.0


# ------------------------------------------------------------------ 真 sqlite：饿度真的会累加

def _run(coro):
    return asyncio.run(coro)


@pytest.fixture()
def dbmod(tmp_path, monkeypatch):
    from ctfagent import db as dbmod_mod
    from ctfagent import projects as projects_mod

    database = dbmod_mod.Database(str(tmp_path / "q.sqlite"))
    monkeypatch.setattr(dbmod_mod, "db", database)
    # projects.py 是 `from .db import db`（模块级绑定），只换 dbmod.db 不够 ——
    # 全量跑时它会写到别的测试留下的库里，于是"单跑过、全量挂"。
    monkeypatch.setattr(projects_mod, "db", database)
    _run(database.connect())
    yield database
    _run(database.close())


def _mk(db, pid: str, *, status: str) -> None:
    _run(db.execute(
        "INSERT INTO projects(id, name, kind, status, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?)",
        (pid, pid, "single", status, 0.0, 0.0),
    ))


def test_waiting_time_accumulates_across_rounds(dbmod):
    from ctfagent import projects as P

    db = dbmod
    _mk(db, "p1", status="idle")
    _run(P.update_status("p1", "queued"))
    row = _run(db.fetchone("SELECT first_queued_at, waited_total FROM projects WHERE id='p1'"))
    assert row["first_queued_at"] is not None and not row["waited_total"]

    # 排队被打断（例如被救援/让槽）→ 这一段等待进累计，本轮起点清零
    _run(db.execute("UPDATE projects SET first_queued_at=? WHERE id='p1'", (1.0,)))
    _run(P.update_status("p1", "idle"))
    row = _run(db.fetchone("SELECT first_queued_at, waited_total FROM projects WHERE id='p1'"))
    assert row["first_queued_at"] is None
    assert row["waited_total"] and row["waited_total"] > 0

    # 再排一次，累计不减
    before = row["waited_total"]
    _run(P.update_status("p1", "queued"))
    row = _run(db.fetchone("SELECT waited_total FROM projects WHERE id='p1'"))
    assert row["waited_total"] == pytest.approx(before)


def test_db_column_and_call_sites_are_wired():
    db_src = (REPO / "backend/ctfagent/db.py").read_text(encoding="utf-8")
    assert '("first_queued_at", "REAL")' in db_src and '("waited_total", "REAL")' in db_src

    proj_src = (REPO / "backend/ctfagent/projects.py").read_text(encoding="utf-8")
    i = proj_src.index('if status == "queued":')
    assert "first_queued_at=COALESCE(first_queued_at" in proj_src[i:i + 400]
    assert "waited_total=IFNULL(waited_total, 0)" in proj_src

    sched = (REPO / "backend/ctfagent/engine/scheduler.py").read_text(encoding="utf-8")
    assert "queue_order.pick_next" in sched and "waited_total" in sched

    resume = (REPO / "backend/ctfagent/engine/hunt_resume.py").read_text(encoding="utf-8")
    assert "queue_order as _qo" in resume and "_qo.hunger" in resume
