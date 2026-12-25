"""通关状态的单向锁：同一个实例世代里，更早的快照不能把 `is_completed` 抹掉。

背景（2026-12-24，mock LLM 闭环实测）：`config` 是一整篇 JSON，多个协程各自
read-modify-write。通关刚写下去，一个几毫秒前取了快照的观察者随后整篇覆盖，就把
`is_completed` 写回 `None` —— 库里出现"分已经拿到了，题却算没通关"。8 次跑里 2 次。

容器状态**不锁**：同世代里"平台又活过来了"是合法复原（`test_mission_instance_stability`
钉着这条边界）；已通关的题对外显示成关闭，由 `platform_stability.display_container_status`
按 `is_completed` 折算。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import projects as pj  # noqa: E402


def _stored(**bm):
    return {"benchmark": {"unique_code": "mk-1", "instance_epoch": 1, **bm}}


def test_completion_survives_a_stale_write():
    stored = _stored(container_status="stopped", is_completed=True)
    incoming = _stored(container_status="available", is_completed=None)
    out = pj._keep_closure_latched(stored, incoming)
    assert out["benchmark"]["is_completed"] is True
    # 容器状态跟着最后写入走：复原是合法的，"已通关"由展示层折算
    assert out["benchmark"]["container_status"] == "available"


def test_completion_flag_survives_even_if_status_is_already_stopped():
    stored = _stored(container_status="stopped", is_completed=True)
    incoming = _stored(container_status="stopped")
    out = pj._keep_closure_latched(stored, incoming)
    assert out["benchmark"]["is_completed"] is True


def test_new_instance_epoch_may_reopen():
    stored = _stored(container_status="stopped", is_completed=True)
    incoming = _stored(container_status="available", is_completed=False)
    incoming["benchmark"]["instance_epoch"] = 2
    out = pj._keep_closure_latched(stored, incoming)
    assert out["benchmark"]["container_status"] == "available"
    assert out["benchmark"]["is_completed"] is False


def test_unrelated_fields_pass_through_untouched():
    stored = _stored(container_status="stopped", is_completed=True)
    incoming = _stored(container_status="stopped", is_completed=True,
                       cumulative_score=250, matched_flag_index="0")
    incoming["hunt"] = {"pass_n": 1}
    out = pj._keep_closure_latched(stored, incoming)
    assert out["benchmark"]["cumulative_score"] == 250
    assert out["hunt"] == {"pass_n": 1}


def test_no_benchmark_block_is_a_no_op():
    assert pj._keep_closure_latched({"benchmark": {}}, {"model": "x"}) == {"model": "x"}


def test_update_config_round_trip_keeps_closure(tmp_path, monkeypatch):
    """走一遍真库：先写 stopped，再让一个"旧快照"整篇覆盖，读回来仍是 stopped。"""
    database = db_mod.Database(str(tmp_path / "latch.db"))
    asyncio.run(database.connect())
    for name, module in list(sys.modules.items()):
        if name.startswith("backend.ctfagent"):
            current = getattr(module, "db", None)
            if isinstance(current, db_mod.Database) and current is not database:
                monkeypatch.setattr(module, "db", database, raising=False)
    try:
        asyncio.run(database.execute(
            "INSERT INTO projects(id, name, kind, target, ports, scope, config, status,"
            " parent_id, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            ("p_latch", "p_latch", "single", None, None, "{}",
             json.dumps(_stored(container_status="available")), "idle", None, 1.0, 1.0),
        ))
        closed = _stored(container_status="stopped", is_completed=True)
        asyncio.run(pj.update_config("p_latch", closed))
        stale = _stored(container_status="available", is_completed=None)
        asyncio.run(pj.update_config("p_latch", stale))
        row = asyncio.run(database.fetchone(
            "SELECT config FROM projects WHERE id=?", ("p_latch",)))
        bm = json.loads(row["config"])["benchmark"]
        assert bm["is_completed"] is True, "旧快照不得把通关状态抹掉"
    finally:
        asyncio.run(database.close())
