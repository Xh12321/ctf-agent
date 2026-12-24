"""审计报告剩余三项（2026-12-12）：档案开关 / 先易后难 / 资源补扫。

对应核验报告 `AUDIT-VERIFY-2026-12-12.md` §15 与待办清单：

| # | 项 | 位置 |
|---|---|---|
| A | `MECHANISMS_PROFILE` 主开关（all/off/core） | `mechanisms.py` + `config` + `loop` |
| B | 先易后难（`benchmark_difficulty_first`） | `benchmark.schedule_fill_ids` |
| C | 资源冻结题末尾补扫 | `benchmark.sweep_resource_blocked` |

（档案开关的详细纪律见 `test_mechanisms_profile.py`，这里只锁 A/B/C 三件事本身。）
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as BM  # noqa: E402
from backend.ctfagent.config import settings  # noqa: E402


# ---------------------------------------------------------------- B) 先易后难

def _pool():
    return [
        {"id": "hard1", "unique_code": "pace-03", "config": {"difficulty": "hard"}, "focus_rank": 1},
        {"id": "easy1", "unique_code": "pace-02", "config": {"difficulty": "easy"}, "focus_rank": 2},
        {"id": "med1", "unique_code": "pace-05", "config": {"difficulty": "medium"}, "focus_rank": 3},
        {"id": "unk1", "unique_code": "pace-09", "config": {}, "focus_rank": 4},
    ]


def _fill(pool, **kw):
    return BM.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={p["id"]: 0 for p in pool},
        progress={p["id"]: 0 for p in pool},
        any_fresh=True, **kw,
    )


def test_difficulty_first_orders_easy_to_hard():
    got = _fill(_pool(), difficulty_first=True)
    assert got.index("easy1") < got.index("med1") < got.index("hard1"), got


def test_unknown_difficulty_goes_last():
    got = _fill(_pool(), difficulty_first=True)
    assert got[-1] == "unk1", f"未知难度不该排前面：{got}"


def test_default_order_unchanged():
    """默认关掉时**行为完全不变**（不能因为加了开关就改变既有排序）。"""
    got = _fill(_pool(), difficulty_first=False)
    assert got == ["hard1", "easy1", "med1", "unk1"], got


def test_switch_defaults_on():
    assert bool(settings.benchmark_difficulty_first) is True


def test_call_site_passes_switch():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "difficulty_first=bool(getattr(settings, \"benchmark_difficulty_first\"" in src


# ---------------------------------------------------------------- C) 资源补扫

class _FakeDb:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self, sql, params=()):
        return [dict(r) for r in self.rows]


def _wire(monkeypatch, rows):
    monkeypatch.setattr(BM, "db", _FakeDb(rows))
    saved: dict = {}

    async def update_config(pid, cfg):
        saved[pid] = cfg
    # sweep 内部是 `from .projects import update_config`（函数内导入），
    # 所以要打在 projects 模块上，不是 benchmark 上。
    import backend.ctfagent.projects as PR
    monkeypatch.setattr(PR, "update_config", update_config)
    return saved


def test_sweep_revives_resource_blocked(monkeypatch):
    rows = [{
        "id": "p_res", "config": json.dumps({
            "environment_blocked": True,
            "completion_reason": "environment_blocked",
            "environment_block": {"kind": "platform_resource_unavailable"},
            "autopilot": False, "resource_failures": 3,
        }),
    }]
    saved = _wire(monkeypatch, rows)
    got = asyncio.run(BM.sweep_resource_blocked("par"))
    assert got == ["p_res"], got
    cfg = saved["p_res"]
    assert cfg["environment_blocked"] is False
    assert cfg["autopilot"] is True
    # 2026-12-15 审计 §5.1：复活时**不清零** resource_failures
    # （清零 = 把"连续 3 次才冻结"的计数器也重置 → 无限复活）。
    assert cfg.get("resource_failures", 3) == 3
    assert cfg.get("resource_revivals") == 1


def test_sweep_leaves_real_env_block_alone(monkeypatch):
    """环境真的坏了（不是资源分配问题）→ 不动。"""
    rows = [{
        "id": "p_env", "config": json.dumps({
            "environment_blocked": True,
            "completion_reason": "environment_blocked",
            "environment_block": {"kind": "unreachable"},
        }),
    }]
    _wire(monkeypatch, rows)
    assert asyncio.run(BM.sweep_resource_blocked("par")) == []


def test_sweep_leaves_progressed_challenges_alone(monkeypatch):
    """已经拿到旗的题不是"白送的分数"，不该被重置。"""
    rows = [{
        "id": "p_done", "config": json.dumps({
            "environment_blocked": True,
            "completion_reason": "environment_blocked",
            "environment_block": {"kind": "platform_resource_unavailable"},
            "correct_flag_count": 1,
        }),
    }]
    _wire(monkeypatch, rows)
    assert asyncio.run(BM.sweep_resource_blocked("par")) == []


def test_sweep_wired_into_autopilot_tick():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "sweep_resource_blocked" in src
    i_def = src.index("async def sweep_resource_blocked")
    i_call = src.index("await sweep_resource_blocked(parent_id)")
    assert i_def < i_call
