"""整组换址的 Intent 迁移 + 3 旗题首遍放宽预算（2026-12-09）。

## 背景

`pace-24`（medium/3 多机）首遍 20 分钟硬停，第 2 遍 `start` 拿到整组新地址：

```
旧 [10.0.180.35:80, 10.0.180.37:80, 10.0.180.34:80]
新 [10.0.180.34:80, 10.0.180.32:80, 10.0.180.33:80]
```

旧的单主机迁移只救了 `.37`（17 条），`.35` 没有独立 target 节点、不在 retired 里，
于是仍有 **25 条** Intent 指向已消失的 `.35` 被 `deferred` —— 判死等于把已证过的面丢掉。

## 本文件锁死

1. `addr_migration_pairs()`：host 还在 → 映射到同 host 的新地址；host 消失 →
   剩下的按原顺序位置映射；相同/空/长度不等都不炸；
2. `rewrite_endpoint_in_intents()`：`host:port`、dot 主机、dashed 主机三种写法都迁，
   并且**只写 result_summary、不改 status**（判死会把计划丢掉）；
3. `flag_count>=3` 的评测题首遍预算放宽到 `benchmark_multiflag_hard_stop_sec`（默认 30 min），
   模板时钟显式指定时不覆盖。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.benchmark as bmk  # noqa: E402
import backend.ctfagent.graph.store as store_mod  # noqa: E402

OLD = ["10.0.180.35:80", "10.0.180.37:80", "10.0.180.34:80"]
NEW = ["10.0.180.34:80", "10.0.180.32:80", "10.0.180.33:80"]


# ---------------------------------------------------------------- 映射规则

def test_preserved_host_maps_to_same_host():
    pairs = bmk.addr_migration_pairs(["10.0.180.34:80"], ["10.0.180.34:8080"])
    assert pairs == [("10.0.180.34:80", "10.0.180.34:8080")], pairs


def test_vanished_hosts_map_by_position():
    pairs = dict(bmk.addr_migration_pairs(OLD, NEW))
    # .34 两边都在 → 不迁（同样的地址）
    assert "10.0.180.34:80" not in pairs
    # 消失的两台按位置对应到剩下的两台
    assert pairs.get("10.0.180.35:80") == "10.0.180.32:80", pairs
    assert pairs.get("10.0.180.37:80") == "10.0.180.33:80", pairs


def test_identical_lists_produce_no_pairs():
    assert bmk.addr_migration_pairs(NEW, NEW) == []


def test_empty_and_uneven_inputs_are_safe():
    assert bmk.addr_migration_pairs([], NEW) == []
    assert bmk.addr_migration_pairs(OLD, []) == []
    pairs = bmk.addr_migration_pairs(OLD, ["10.0.180.32:80"])
    assert len(pairs) == 1, pairs


# ---------------------------------------------------------------- 文本迁移

class _FakeDb:
    def __init__(self, rows):
        self.rows = rows
        self.updates = []

    async def fetchall(self, sql, params=()):
        return [dict(r) for r in self.rows]

    async def execute(self, sql, params=()):
        self.updates.append(params)
        return None


ROW = {
    "id": "i1",
    "strategy_key": "0-10-180-35-80::auth_surface",
    "description": "枚举 10.0.180.35:80 的登录/鉴权入口",
    "rationale": "入口 10.0.180.35 的信道",
    "from_keys": '["svc:80/http@10.0.180.35"]',
}


def _wire(monkeypatch):
    fake = _FakeDb([ROW])
    monkeypatch.setattr(store_mod, "db", fake)
    return fake


def test_endpoint_migration_rewrites_port_and_host(monkeypatch):
    fake = _wire(monkeypatch)
    n = asyncio.run(store_mod.rewrite_endpoint_in_intents(
        "p1", "10.0.180.35:80", "10.0.180.32:80"))
    assert n == 1
    sk, desc, rat, fk, note, iid = fake.updates[0]
    assert "10.0.180.32:80" in desc, desc
    assert "10.0.180.35" not in desc, desc
    assert "10.0.180.32" in rat, rat
    assert "10.0.180.32" in fk, fk
    # dashed 形式也要迁
    assert "10-180-35" not in sk and "10-180-32" in sk, sk
    # 只标「需复核」，不改 status
    assert "复核" in note, note
    assert iid == "i1"


def test_endpoint_migration_noop(monkeypatch):
    fake = _wire(monkeypatch)
    assert asyncio.run(store_mod.rewrite_endpoint_in_intents("p1", "10.0.180.35:80", "10.0.180.35:80")) == 0
    assert asyncio.run(store_mod.rewrite_endpoint_in_intents("p1", "", "10.0.180.32:80")) == 0
    assert asyncio.run(store_mod.rewrite_endpoint_in_intents("p1", "a.example:80", "10.0.180.32:80")) == 0
    assert fake.updates == []


def test_migration_does_not_touch_status():
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    seg = src[src.index("async def rewrite_endpoint_in_intents"):]
    seg = seg[: seg.index("async def rewrite_host_in_graph")]
    assert "SET status" not in seg.upper(), "迁移不许改 status（判死会把计划丢掉）"
    assert "result_summary" in seg


def test_bind_container_calls_migration():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _bind_container"):]
    seg = seg[: seg.index('_CONTAINER_RUNNING_STATES')]
    assert "addr_migration_pairs" in seg
    assert "rewrite_endpoint_in_intents" in seg


# ---------------------------------------------------------------- 预算

def test_multiflag_budget_setting_exists():
    from backend.ctfagent.config import settings
    assert int(getattr(settings, "benchmark_multiflag_hard_stop_sec", 0)) == 1800


def test_multiflag_budget_applied_in_loop():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("runtime_hard = hunt_runtime_hard_stop_sec("):]
    seg = seg[: seg.index("cap_txt = format_duration_zh(runtime_hard)")]
    assert "benchmark_multiflag_hard_stop_sec" in seg, "3 旗题预算没接上"
    assert "_pinned" in seg, "没保护模板时钟显式指定"
    # 2026-12-31：判据搬进 engine/multiflag_budget.plan()（只出读数、不改跑法），
    # 等价性由 test_multiflag_budget.py::test_equivalence_table 逐例锁住。
    assert "multiflag_plan(" in seg and "pinned=bool(_pinned)" in seg, \
        "3 旗题预算没接上（判据应经 multiflag_budget.plan）"
