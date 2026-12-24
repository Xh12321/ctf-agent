"""events 保留策略（审计遗留项，2026-12-12）。

## 为什么

`events` 是只增表：四局实测每局约 1.6k 条，长跑会一直涨，
`_recent_events_rows(..., limit=40)` 这类"取最近 N 条"的查询也会被拖慢。

## 规则

- 每题只保留最近 `events_retention_per_project` 条（默认 20000）；
- **`flag` / `usage` 永不删**：旗与成本账是审计依据，删了就没法复盘；
- 清理失败静默（不该影响做题）。

## 本文件锁死

1. 未超限的项目不产生 DELETE；
2. 超限时按 `id < cutoff` 删，cutoff 取第 N 新的一条；
3. DELETE 里带 `type NOT IN ('flag','usage')`；
4. 开关为 0 / None 时完全不动。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import events as EV  # noqa: E402


class _FakeDb:
    def __init__(self, counts, cutoff_id=500):
        self.counts = counts
        self.cutoff_id = cutoff_id
        self.deletes: list[tuple[str, tuple]] = []

    async def fetchall(self, sql, params=()):
        if "DISTINCT project_id" in sql:
            return [{"project_id": p} for p in self.counts]
        return []

    async def fetchone(self, sql, params=()):
        if "COUNT(*)" in sql:
            pid = params[0]
            # 第一次问返回原始条数，删完后再问返回保留条数
            if not self.deletes:
                return {"c": self.counts[pid]}
            return {"c": min(self.counts[pid], params[1] if len(params) > 1 else 0) or 0}
        if "OFFSET" in sql:
            return {"id": self.cutoff_id}
        return None

    async def execute(self, sql, params=()):
        self.deletes.append((sql, params))


def test_no_delete_when_under_limit(monkeypatch):
    fake = _FakeDb({"p1": 100})
    monkeypatch.setattr(EV, "db", fake)
    assert asyncio.run(EV.prune_events(20000)) == 0
    assert fake.deletes == []


def test_delete_when_over_limit(monkeypatch):
    fake = _FakeDb({"p1": 25000})
    monkeypatch.setattr(EV, "db", fake)
    asyncio.run(EV.prune_events(20000))
    assert len(fake.deletes) == 1
    sql, params = fake.deletes[0]
    assert "DELETE FROM events" in sql
    assert "id < ?" in sql
    assert params[0] == "p1" and params[1] == 500


def test_delete_never_touches_flag_or_usage(monkeypatch):
    fake = _FakeDb({"p1": 25000})
    monkeypatch.setattr(EV, "db", fake)
    asyncio.run(EV.prune_events(20000))
    sql, params = fake.deletes[0]
    assert "type NOT IN" in sql, "没排除 flag/usage，旗与成本账会被删掉"
    assert "flag" in params and "usage" in params


def test_disabled_by_zero(monkeypatch):
    fake = _FakeDb({"p1": 999999})
    monkeypatch.setattr(EV, "db", fake)
    assert asyncio.run(EV.prune_events(0)) == 0
    assert fake.deletes == []


def test_wired_into_startup():
    src = (REPO / "backend/ctfagent/main.py").read_text(encoding="utf-8")
    assert "prune_events" in src, "启动时没接清理"
    assert "events_retention_per_project" in src
