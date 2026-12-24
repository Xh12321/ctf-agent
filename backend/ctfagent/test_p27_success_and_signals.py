"""P27 方向性停滞信号 + 成功蒸馏的回归测试（2026-11-19）。

## 缺陷 1：Critic 被"本地忙=有进展"挡住了

Critic 原触发口径是 `no_progress` / `idle_plans`，但这两个计数会被
**本地长计算**重置（`hunt_clock.workspace_has_fresh_artifact` /
`should_reset_graph_idle` 的 local_progress）。

本场 g-02 实测：agent 在**错误方向上勤奋地**构造一小时 pickle payload，
每次本地写文件都算"有进展"，`no_progress` 永远不涨，**Critic 一次没触发**。
而它的意图表里：`deferred` 19 条、`fingerprint` 族失败 5 次 —— 全都爆表。

**原则：本地忙 ≠ 方向对。**

## 缺陷 2：成功经验没有沉淀路径

`faildistill` 只蒸馏失败（P23 修的）。但 P25 那场 78 条台账里 74 条是
可迁移的成功结论（「PHP 宽松比较可被 JSON 布尔 true 绕过」
「布隆过滤器 mmh3 通用多碰撞」），却没有任何代码路径把它们变成 lesson。

## 本文件锁死的行为

1. `direction_stall_signals` 能从意图表算出 deferred / 同族重复失败；
2. `critic_due` 在**旧口径为 False 时**，靠这两个信号也能返回 True；
3. 信号阈值可调；`0` 表示关闭该信号；
4. 成功蒸馏**只在真通关时**产 lesson（没通关不写，避免把运气当手法）；
5. 特化片段（IP/flag/URL/端口）被**替换成占位符**而非整句丢弃；
   全是占位符的行丢弃；
6. 产出的 lesson 必须能过 `methodology.scrub_lesson`。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.critic import (  # noqa: E402
    DEFERRED_SIGNAL,
    REPEAT_FAIL_SIGNAL,
    critic_due,
    direction_stall_signals,
)
from backend.ctfagent.memory.successdistill import (  # noqa: E402
    build_success_lesson,
    facts_from_ledger,
    transferable_fact,
    winning_chain,
)
from backend.ctfagent.memory.methodology import scrub_lesson  # noqa: E402


# --------------------------------------------------------------------------
# 缺陷 1：方向性停滞信号
# --------------------------------------------------------------------------

def _intents(deferred: int = 0, fail_family: str = "", fails: int = 0) -> list[dict]:
    rows: list[dict] = []
    for i in range(deferred):
        rows.append({"status": "deferred", "strategy_key": f"v::tac{i}"})
    for i in range(fails):
        rows.append({
            "status": "disproved",
            "strategy_key": f"v::{fail_family}",
            "failure_fingerprint": f"失败{i}",
        })
    return rows


def test_signals_count_deferred():
    sig = direction_stall_signals(_intents(deferred=7))
    assert sig["deferred"] == 7
    assert sig["stalled"] is True


def test_signals_count_repeat_failures():
    # 2026-12-09 平台实测修正：同族失败阈值 5（4 次属正常变体探索，不算停滞）。
    sig = direction_stall_signals(_intents(fail_family="fingerprint", fails=5))
    assert sig["repeat_fail"] == "fingerprint"
    assert sig["max_repeat"] == 5
    assert sig["stalled"] is True


def test_signals_empty_is_not_stalled():
    for rows in (None, [], [{"status": "open", "strategy_key": "v::x"}]):
        sig = direction_stall_signals(rows)
        assert sig["stalled"] is False


def test_critic_due_old_lens_false_but_signal_true():
    """核心回归：本场 g-02 的形态 —— 旧口径 False，新信号 True。"""
    old = critic_due(no_progress=0, idle_plans=0, critic_limit=3, already_ran=0)
    assert old is False, "旧口径不应该触发（本地忙=有进展）"
    new = critic_due(
        no_progress=0, idle_plans=0, critic_limit=3, already_ran=0,
        deferred=DEFERRED_SIGNAL, max_repeat_fail=REPEAT_FAIL_SIGNAL,
    )
    assert new is True, "方向性停滞信号必须能独立触发"


def test_critic_due_respects_run_cap():
    """已请满 2 次后不再请（与旧逻辑一致）。"""
    assert critic_due(
        no_progress=0, idle_plans=0, critic_limit=3, already_ran=2,
        deferred=99, max_repeat_fail=99,
    ) is False


def test_critic_due_threshold_boundary():
    assert critic_due(critic_limit=3, deferred=DEFERRED_SIGNAL - 1) is False
    assert critic_due(critic_limit=3, deferred=DEFERRED_SIGNAL) is True
    assert critic_due(critic_limit=3, max_repeat_fail=REPEAT_FAIL_SIGNAL - 1) is False
    assert critic_due(critic_limit=3, max_repeat_fail=REPEAT_FAIL_SIGNAL) is True


def test_critic_due_disabled_by_zero_limit():
    assert critic_due(critic_limit=0, deferred=99, max_repeat_fail=99) is False


def test_direction_signals_wired_in_loop():
    """loop 必须真的把信号算出来传进 critic_due（否则等于没接）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "direction_stall_signals(" in src
    assert "deferred=int(_sig.get(\"deferred\")" in src
    assert "max_repeat_fail=int(_sig.get(\"max_repeat\")" in src


# --------------------------------------------------------------------------
# 缺陷 2：成功蒸馏
# --------------------------------------------------------------------------

_LEDGER = (
    "# FINDINGS\n\n## 已确认\n\n"
    "- [CONFIRMED] RCBC CBC-MAC 长度扩展伪造导致签名复用 | 证据: 无长度编码 | 时刻: 12:00\n"
    "- [CONFIRMED] 10.0.1.2:8080 暴露完整源码与 docker-compose | 证据: 目录索引 | 时刻: 12:01\n"
    "- [REJECTED] gopher 走 SSRF | 证据: WAF | 时刻: 12:02\n"
    "- [CONFIRMED] 布隆过滤器 mmh3 通用多碰撞可绕过管理员校验 | 证据: 32B | 时刻: 12:03\n"
)


def test_transferable_replaces_specialized_fragments():
    """特化片段替换成占位符，而不是整句丢弃（P27 改进）。"""
    got = transferable_fact("10.0.189.188:80 暴露完整源码与 docker-compose")
    assert "某主机" in got, got
    assert "10.0.189" not in got, got


def test_transferable_keeps_technique_sentence():
    """被 flag 字面量带坏的手法句，剥掉 flag 后要保留。"""
    got = transferable_fact("攻击成功：把 13 选 1 的噪声线性化成 one-hot 变量")
    assert got != ""


def test_transferable_drops_placeholder_only():
    assert transferable_fact("10.0.1.1 9999") == ""


def test_facts_from_ledger_only_confirmed():
    facts = facts_from_ledger(_LEDGER)
    assert len(facts) == 3, facts
    assert not any("gopher" in f for f in facts), "REJECTED 不应进"


def test_winning_chain_from_graph():
    graph = {
        "nodes": [
            {"key": "target:t", "type": "target"},
            {"key": "svc:80/http", "type": "service"},
            {"key": "vuln:path-traversal", "type": "vuln"},
            {"key": "goal:flag1", "type": "goal"},
        ],
        "edges": [
            {"from": "target:t", "to": "svc:80/http"},
            {"from": "svc:80/http", "to": "vuln:path-traversal"},
            {"from": "vuln:path-traversal", "to": "goal:flag1"},
        ],
    }
    chain = winning_chain(graph)
    assert chain, "应从目标图抽出骨架链"
    assert "goal" in chain


def test_winning_chain_empty_without_goal():
    graph = {"nodes": [{"key": "target:t", "type": "target"}], "edges": []}
    assert winning_chain(graph) == ""


def test_build_success_lesson_none_without_material():
    assert build_success_lesson() is None


def test_success_lesson_passes_scrub():
    """产出的 lesson 必须能过 scrub_lesson（否则 upsert 时被静默丢弃）。"""
    facts = facts_from_ledger(_LEDGER)
    lesson = build_success_lesson(facts=facts, chain="target → service(http) → vuln(lfi) → goal")
    assert lesson is not None
    assert scrub_lesson(lesson) is not None, "成功 lesson 被 scrub 丢弃"


def test_success_lesson_marks_win():
    lesson = build_success_lesson(facts=["某手法可绕过校验"], chain="a → b → c")
    assert lesson["wins"] == 1 and lesson["fails"] == 0


def test_distill_successes_requires_completion():
    """没通关不产 lesson —— 只在本项目确有正确 flag / goal 链时才写。"""
    src = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    assert "async def distill_successes(" in src
    assert "if n_flags <= 0 and not chain:" in src, "缺通关判据"


def test_success_distill_wired_in_session_close():
    src = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "distill_successes" in src, "收尾未接成功蒸馏"