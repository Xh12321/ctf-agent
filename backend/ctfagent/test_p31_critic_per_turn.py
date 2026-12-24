"""P31-5 Critic 方向性停滞信号挪到每轮常规路径的回归测试（2026-11-23）。

## 问题（v1 跑分实测暴露）

`direction_stall_signals` 此前**只在 `graph_idle` / `stall` 判定点**求值
——也就是"已经卡住之后"。

而最危险的状态恰恰是**还没卡死**：

```
flag 一直在进账（agent 有产出，看着在忙）
但 deferred 在涨 / 同一战术族反复失败（方向其实已经错了）
```

这种状态永远进不了 stall 判定分支，信号就永远没机会被求值。

实测：v1 场 3 个大题（b-01 / b-02 / b-03）信号**全部达标**
（deferred 16/15/12 ≥ 6；同族失败 6/4/3 ≥ 3），**Critic 一次没被请**。

## 本文件锁死的行为

1. loop 里必须有**每轮常规路径**的信号检查点
   （`_evaluate_supervisor` 之后、`completed_turn` 之前）；
2. 该检查点必须把信号**传进** `_maybe_consult_critic`（不重复查库）；
3. 信号计算抽成独立函数 `_compute_direction_signals`（失败返回空、不抛）；
4. `signals` 参数允许调用方传入预计算信号（避免同轮重复查库）；
5. Critic 介入后，纠偏注入**下一轮**（`critic_block_pending`），
   不是当轮；
6. 旧的 stall 判定点调用点**保留**（卡死时兜底 + 公平窗口重置）。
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

LOOP_SRC = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# 1. 每轮常规路径的检查点存在
# --------------------------------------------------------------------------

def test_loop_has_per_turn_direction_checkpoint():
    """必须有「每轮常规路径」方向的信号检查点。"""
    assert "_compute_direction_signals" in LOOP_SRC, "缺 _compute_direction_signals"
    # 检查点必须挂在本轮收尾处（_evaluate_supervisor 之后）
    i_eval = LOOP_SRC.find("await _evaluate_supervisor(")
    i_sig = LOOP_SRC.find("_compute_direction_signals(project_id)", i_eval)
    assert i_sig > 0, "每轮路径没有信号计算"
    assert i_sig - i_eval < 4000, "信号计算点离 _evaluate_supervisor 太远（应在本轮收尾）"


def test_checkpoint_passes_signals_to_consult():
    """检查点必须把信号传进 _maybe_consult_critic（避免同轮重复查库）。

    窗口放宽：2026-12-09 战术族耗尽改造在信号计算与 consult 之间插入了
    持久化步骤，固定 1200 字符窗口会误报；这里改为在 consult 调用块内查找。
    """
    i = LOOP_SRC.find("_compute_direction_signals(project_id)")
    assert i > 0
    j = LOOP_SRC.find("_maybe_consult_critic(", i)
    assert j > 0, "信号计算后没有调用 _maybe_consult_critic"
    seg = LOOP_SRC[j: j + 1400]
    assert "signals=_sig_now" in seg, "信号没传进 _maybe_consult_critic"


def test_compute_direction_signals_is_safe():
    """信号计算抽成独立函数，且失败不抛。"""
    assert "async def _compute_direction_signals(" in LOOP_SRC
    i = LOOP_SRC.find("async def _compute_direction_signals(")
    seg = LOOP_SRC[i: i + 900]
    assert "except Exception" in seg, "信号计算未兜住异常"
    assert "return {}" in seg, "异常时必须返回空字典"


def test_consult_accepts_precomputed_signals():
    """_maybe_consult_critic 必须支持传入预计算 signals。"""
    assert "signals: dict | None = None" in LOOP_SRC
    i = LOOP_SRC.find("async def _maybe_consult_critic(")
    seg = LOOP_SRC[i: i + 3000]
    assert "if isinstance(signals, dict) and signals:" in seg


# --------------------------------------------------------------------------
# 2. 行为语义（纯逻辑）
# --------------------------------------------------------------------------

def test_due_with_only_direction_signals():
    """光靠方向性信号就该能触发（这正是 v1 场漏掉的场景）。"""
    assert critic_due(
        no_progress=0, idle_plans=0, critic_limit=3, already_ran=0,
        deferred=DEFERRED_SIGNAL, max_repeat_fail=0,
    ) is True, "方向性信号独立触发失败"


def test_stalled_flag_matches_thresholds():
    """deferred 与同族失败各自达阈值即 stalled。"""
    rows_def = [{"status": "deferred", "strategy_key": f"v::t{i}"} for i in range(DEFERRED_SIGNAL)]
    sig = direction_stall_signals(rows_def)
    assert sig["stalled"] is True and sig["deferred"] == DEFERRED_SIGNAL

    rows_rep = [
        {"status": "disproved", "strategy_key": "v::ssrf", "failure_fingerprint": f"x{i}"}
        for i in range(REPEAT_FAIL_SIGNAL)
    ]
    sig2 = direction_stall_signals(rows_rep)
    assert sig2["stalled"] is True and sig2["max_repeat"] == REPEAT_FAIL_SIGNAL


def test_signal_computation_is_cheap_enough_for_every_turn():
    """每轮都要算 → 意图表查询必须有上限（不能全表扫）。"""
    i = LOOP_SRC.find("async def _compute_direction_signals(")
    seg = LOOP_SRC[i: i + 900]
    assert "limit=60" in seg, "意图查询没有 limit（每轮扫全表会拖慢）"


# --------------------------------------------------------------------------
# 3. 旧调用点保留
# --------------------------------------------------------------------------

def test_stall_call_sites_preserved():
    """旧的 stall 判定点调用点保留（卡死时兜底 + 公平窗口重置）。"""
    assert LOOP_SRC.count("_maybe_consult_critic(") >= 4, "旧调用点被误删"
