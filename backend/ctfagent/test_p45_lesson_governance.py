"""P45 回归：lesson 生命周期治理（2026-11-28）。

## 背景

Ratchet（2026）实测：**LLM 自写技能库 +0.0pp，人写 +16.2pp**，瓶颈是
"没有图书管理员"——缺退役、缺活跃容量上限，技能库会**静默漂移**（library drift），
最坏情况跌破"不用技能"的基线。

我们的现场：786 条 lesson 只进不出；而且 `evolve_after_run` 里原本是
`del project_id, won` —— **只有通关局给 lesson 加分，失败局从不扣分**，
反馈环缺了一半。

## 本文件锁死

1. 成败都要记证据（失败局也记 fail）；
2. 贡献分 =（成功−失败）/试用；试用 ≥3 且 ≤ −τ 才退役；
3. 活跃超 cap 时挤掉"最没证据 + 最老"的，`wins≥3` 受保护；
4. 退役只打标不删除；注入侧（retrieve_lessons）过滤退役；
5. 有节流（`maybe_curate` 只在超 cap×1.15 时跑）。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.memory.governance as gov  # noqa: E402


class _FakeDb:
    def __init__(self, memory_rows=None, stats_rows=None):
        self.memory_rows = memory_rows or []
        self.stats_rows = stats_rows or []
        self.executed = []

    async def fetchall(self, sql, args=()):
        if "lesson_evidence" in sql and "GROUP BY" in sql:
            return list(self.stats_rows)
        if "FROM memory" in sql:
            return list(self.memory_rows)
        return []

    async def fetchone(self, sql, args=()):
        for r in self.memory_rows:
            if r.get("id") == (args or [""])[0]:
                return {"tags": r.get("tags")}
        return None

    async def execute(self, sql, args=()):
        self.executed.append((sql, args))
        return None


def _lesson(lid, *, wins=0, fails=0, idea="某手法", created=1.0):
    return {"id": lid, "tags": "[]", "created_at": created,
            "content": json.dumps({"idea": idea, "wins": wins, "fails": fails}, ensure_ascii=False)}


def test_negative_contribution_retires_after_min_trials(monkeypatch):
    db = _FakeDb(
        memory_rows=[_lesson("m_bad", wins=5), _lesson("m_ok", wins=1)],
        stats_rows=[
            {"lesson_id": "m_bad", "trials": 4, "succ": 1},   # c = (1-3)/4 = -0.5
            {"lesson_id": "m_ok", "trials": 4, "succ": 3},    # c = +0.5
        ],
    )
    monkeypatch.setattr(gov, "db", db)
    res = asyncio.run(gov.curate(apply=True, cap=100))
    assert res["retired"] == 1, res
    retired_ids = [r["id"] for r in res["samples"]]
    assert "m_bad" in retired_ids and "m_ok" not in retired_ids
    updates = [a for s, a in db.executed if "UPDATE memory" in s]
    assert updates and '"status": "retired"' in str(updates[0]).replace("'", '"')


def test_not_enough_trials_keeps_lesson(monkeypatch):
    db = _FakeDb(memory_rows=[_lesson("m_new")],
                 stats_rows=[{"lesson_id": "m_new", "trials": 1, "succ": 0}])
    monkeypatch.setattr(gov, "db", db)
    res = asyncio.run(gov.curate(apply=True, cap=100, min_trials=3))
    assert res["retire_candidates"] == 0, "试用不足 3 次不应按贡献退役"


def test_capacity_evicts_weakest_but_protects_proven(monkeypatch):
    rows = [_lesson(f"m_{i}", wins=0, created=float(i)) for i in range(6)]
    rows.append(_lesson("m_proven", wins=5, created=0.1))     # 最老但有 5 胜 → 保护
    db = _FakeDb(memory_rows=rows, stats_rows=[])
    monkeypatch.setattr(gov, "db", db)
    res = asyncio.run(gov.curate(apply=True, cap=3))
    retired = {r["id"] for r in res["samples"]}
    assert "m_proven" not in retired, "已证（wins≥3）的 lesson 不该被容量淘汰"
    assert len(retired) >= 3


def test_maybe_curate_throttled(monkeypatch):
    db = _FakeDb(memory_rows=[_lesson(f"m_{i}") for i in range(10)], stats_rows=[])
    monkeypatch.setattr(gov, "db", db)
    assert asyncio.run(gov.maybe_curate(cap=400)) is None, "远未超 cap 时不该触发"
    assert asyncio.run(gov.maybe_curate(cap=5)) is not None, "超 cap×1.15 时应触发"


def test_retired_lessons_are_filtered_from_retrieval():
    src = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    seg = src[src.index("async def retrieve_lessons"):]
    seg = seg[: seg.index("if not rows:")]
    assert "retired" in seg, "注入侧没过滤退役 lesson"


def test_evidence_recorded_on_both_outcomes():
    src = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    seg = src[src.index("async def evolve_after_run"):]
    seg = seg[: seg.index("async def distill_successes")]
    assert "record_evidence(" in seg, "收尾没有记录 lesson 证据"
    assert "del project_id" not in seg, "project_id 被 del 掉会导致证据落不进去"
    assert "success=bool(ok)" in seg
