"""P40 回归：意图池治理 + 提示/人工指令入库（2026-11-28）。

## 背景（BCTF2026 实测）

1. **意图池无界增长**：全局生成 2824 条，open 1690（60%），`attempt_count`
   合计只有 120（**4.2%**）、verified 9。最极端单题 629 条意图只尝试 13 条。
   根因：`refresh_derived_intents` 每次刷新都遍历**全图**，节点数 × 战术数。
2. **提示/人工指令完全不入库**：平台提示 5 题（各扣 10%）、人工 steer 18 次/7 题，
   而知识库里含「steer/人工提示」的 lesson 是 **0 条** ——
   下次同类「判据陷阱」仍会卡在同一点。

## 本文件锁死

1. `expire_stale_intents`：长时间未执行的 open 意图被搁置，且保底保留 top-N；
2. `refresh_derived_intents`：增量派生（只给上次刷新后变过的节点）+ 单次节点上限；
3. `hint_fact`：**轻脱敏**（抹 IP/flag/密钥），保留方法论原话；
4. `facts_from_env_notes`：能从台账 ENV 段抽出 hint/steer；
5. `build_hint_lesson`：产物带 `origin`、能过 scrub、key 与成功手法不冲突；
6. 接线：request_hint 落 ENV、人工 steer 落 ENV、收尾蒸馏产 hint lesson。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.graph.store as store_mod  # noqa: E402
from backend.ctfagent.memory.methodology import scrub_lesson  # noqa: E402
from backend.ctfagent.memory.successdistill import (  # noqa: E402
    build_hint_lesson,
    fact_key,
    facts_from_env_notes,
    hint_fact,
)


# ---------------------------------------------------------------- P40-2 脱敏/解析

HINT = ("所有路径都恒 502 是假穷尽——这不是应用面已关闭，而是同一观测通道的失败；"
        "必须换观测通道（绝对 URI / 非默认 Host / 同 TCP 连接对照）再做差分。")


def test_hint_fact_keeps_methodology_masks_target_details():
    got = hint_fact(HINT + " 目标 10.0.182.114，flag{abc12345}，见 http://x.test/a")
    assert got, "方法论原话被整句丢弃了"
    assert "假穷尽" in got and "观测通道" in got, "关键判据没保住"
    assert "10.0.182.114" not in got
    assert "flag{abc12345}" not in got


def test_short_hint_rejected():
    assert hint_fact("嗯") == ""


def test_facts_from_env_notes_parses_hint_and_steer():
    ledger = (
        "## 已确认\n- [CONFIRMED] 某个普通结论 | 证据: x | 时刻: 10:00\n"
        "## 环境故障\n"
        "- [ENV] hint: 先确认 vhost 再打路径 | 证据: 卡点: 502 | 时刻: 10:20\n"
        "- [ENV] steer: 题目编号在 header 里 | 时刻: 10:30\n"
    )
    got = facts_from_env_notes(ledger)
    kinds = {k for k, _ in got}
    assert kinds == {"hint", "steer"}, got
    assert any("vhost" in f for _, f in got)


def test_facts_from_env_notes_empty_on_plain_ledger():
    assert facts_from_env_notes("- [CONFIRMED] 只有确认行 | 时刻: 10:00") == []


# ---------------------------------------------------------------- P40-2 lesson

def test_build_hint_lesson_marks_origin_and_survives_scrub():
    # 实际调用方（distill_successes）会把当前图信号传进来，这里模拟
    d = build_hint_lesson("hint", HINT, when=["auth_surface", "http", "php"])
    assert d is not None
    assert d["origin"] == "hint"
    assert "平台提示" in d["idea"]
    assert d["when"], "hint lesson 没挂信号，strict 打分会直接丢弃"
    s = scrub_lesson(d)
    assert s is not None, "hint lesson 被 scrub 丢了"
    assert s["idea"] and s["lesson_key"] == d["lesson_key"]
    assert s["when"], "scrub 把 when 洗空了"


def test_hint_lesson_falls_back_to_text_signals():
    """没有图信号时，至少尝试从提示文本抽 cue。"""
    d = build_hint_lesson("steer", "登录框有 JWT，先看 jwt 的 alg 是否能改成 none")
    assert d is not None
    assert "auth_surface" in (d.get("when") or [])


def test_hint_key_differs_from_success_key():
    d = build_hint_lesson("steer", HINT)
    assert d is not None
    assert d["lesson_key"] != fact_key(HINT), "hint 与普通手法撞 key"


def test_hint_lesson_without_signals_still_has_key():
    d = build_hint_lesson("hint", "注意别在门外迭代 payload，先过认证")
    assert d and d["lesson_key"]


# ---------------------------------------------------------------- P40-1 意图治理

class _FakeDb:
    def __init__(self, rows):
        self.rows = rows
        self.executed = []

    async def fetchall(self, sql, args=()):
        self.executed.append(sql)
        return list(self.rows)

    async def fetchone(self, *a, **k):
        return None

    async def execute(self, *a, **k):
        return None


def test_expire_stale_intents_defers_old_ones(monkeypatch):
    fake = _FakeDb([{"id": "i_old1"}, {"id": "i_old2"}])
    monkeypatch.setattr(store_mod, "db", fake)
    calls = []

    async def _set(pid, iid, status, **_kw):
        calls.append((iid, status))

    monkeypatch.setattr(store_mod, "set_intent_status", _set)
    monkeypatch.setattr(store_mod, "invalidate_graph_cache", lambda _p: None)
    n = asyncio.run(store_mod.expire_stale_intents("p_x"))
    assert n == 2
    assert all(st == "deferred" for _, st in calls), calls
    sql = " ".join(fake.executed)
    assert "attempt_count=0" in sql, "没有限定「从未被执行」——会把正在推进的意图也搁置"
    assert "ORDER BY priority DESC" in sql, "没有保留 top-N 保底"


def test_expire_disabled_when_ttl_zero(monkeypatch):
    fake = _FakeDb([{"id": "i1"}])
    monkeypatch.setattr(store_mod, "db", fake)
    assert asyncio.run(store_mod.expire_stale_intents("p_x", stale_sec=0)) == 0


def test_refresh_is_incremental_and_capped():
    src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    seg = src[src.index("async def refresh_derived_intents"):]
    seg = seg[: seg.index("async def derive_intents_for_finding")]
    assert "_INTENT_LAST_WALL" in seg, "没有增量基线（每次刷新都会全图重派生）"
    assert "_INTENT_NODE_CAP" in seg, "没有单次节点上限"
    assert "prev_wall" in seg
    assert "expire_stale_intents(" in seg, "刷新后没有做意图池过期治理"


def test_hint_and_steer_wired():
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert 'fact=f"hint: ' in tools, "request_hint 没把提示写进台账"
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert 'fact=f"steer: ' in loop, "人工 steer 没写进台账"
    evolve = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    assert "build_hint_lesson" in evolve, "收尾蒸馏没有产出 hint lesson"
    assert "facts_from_env_notes" in evolve
