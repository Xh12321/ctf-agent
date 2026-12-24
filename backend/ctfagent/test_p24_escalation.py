"""P24-1 stall 触发模型升级的回归测试（2026-11-18）。

## 防的回归

1. **升级只进不退**：已在最后一档 / 没配 model_chain → 必须返回 None
   （否则会来回跳，浪费预算且模型上下文反复重置）。
2. **升级要真的换模型**：ProjectAgent 的 `self.model` 是构造时取的
   （session.py:100），只改 `projects.config.model` 而不刷新 agent，
   等于"升级了但还是旧模型在跑" —— 回归锁死这一点。
3. **可关闭**：设置项 `escalation_on_stall=false` 时完全回到旧行为。
4. **升级只改模型，不动图**：已写进攻击图的意图必须保持原状态。
5. **事件可追溯**：升级必须写进 events，否则事后无法判断"升级有没有用"。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import escalation as escalation_mod  # noqa: E402
from backend.ctfagent.engine.escalation import (  # noqa: E402
    REASON_GRAPH_IDLE,
    REASON_STALL,
    chain_models,
    current_chain_index,
    escalation_enabled,
    next_escalation_model,
)


# --------------------------------------------------------------------------
# 纯逻辑（不需要 DB）
# --------------------------------------------------------------------------

def test_escalation_enabled_default_true():
    assert escalation_enabled({}) is True
    assert escalation_enabled(None) is True
    assert escalation_enabled({"escalation_on_stall": True}) is True


def test_escalation_can_be_disabled():
    assert escalation_enabled({"escalation_on_stall": False}) is False
    assert escalation_enabled({"escalation_on_stall": "false"}) is False
    assert escalation_enabled({"escalation_on_stall": "off"}) is False
    assert escalation_enabled({"escalation_on_stall": "0"}) is False


def test_chain_models_dedup_and_strip():
    cfg = {"model_chain": [" a ", "b", "a", "", None, "c"]}
    assert chain_models(cfg) == ["a", "b", "c"]


def test_next_escalation_model_walks_forward():
    cfg = {"model_chain": ["flash", "pro", "ultra"], "model_chain_index": 0}
    assert next_escalation_model(cfg) == "pro"
    cfg["model_chain_index"] = 1
    assert next_escalation_model(cfg) == "ultra"


def test_next_escalation_model_none_at_last():
    """已在最后一档 → 没有下一档（只进不退，不能回退）。"""
    cfg = {"model_chain": ["flash", "pro"], "model_chain_index": 1}
    assert next_escalation_model(cfg) is None


def test_default_chain_and_explicit_empty_chain(monkeypatch):
    # 未配置 provider/链时，默认链只跟随控制台 deepseek（控制台 openai 会阻止）。
    monkeypatch.setattr(escalation_mod, "_console_default_provider", lambda: "deepseek")
    assert next_escalation_model({}) == "deepseek-reasoner"
    assert next_escalation_model({"model_chain": []}) is None
    # 单元素链没有"下一档"
    assert next_escalation_model({"model_chain": ["only"]}) is None


def test_current_chain_index_robust():
    assert current_chain_index({}) == 0
    assert current_chain_index({"model_chain_index": 2}) == 2
    assert current_chain_index({"model_chain_index": "bad"}) == 0
    assert current_chain_index({"model_chain_index": -3}) == 0


def test_reason_constants():
    assert REASON_STALL == "stall"
    assert REASON_GRAPH_IDLE == "graph_idle"


# --------------------------------------------------------------------------
# 接入点（静态检查：三个 stall 判定点都要先升级再判失败）
# --------------------------------------------------------------------------

def test_loop_has_escalation_hook():
    """loop.py 必须真的接了升级钩子（否则模块写了没人用）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_try_escalate_on_stall" in src, "loop.py 未接入升级钩子"
    # 三个判定点：图空转(运行中) / 图空转(预检) / stall 闸门
    assert src.count("_try_escalate_on_stall(") >= 4, "升级钩子调用点太少（定义+3处判定）"


def test_escalation_refreshes_agent_model():
    """升级后必须刷新 agent.self.model —— 它是构造时取的，不刷新等于白升级。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "agent.model = project_model(new_model)" in src, \
        "升级后没刷新 agent.model（ProjectAgent 构造时取值，不刷新仍用旧模型）"
    # 还要通过真正的 hunt 重建入口清掉旧模型进程，保留后台 review。
    assert "await agent.restart_hunt_sessions(connect=True)" in src, \
        "升级后必须重建旧模型的常驻 Pi，而不是只 abort 后继续复用"


def test_escalation_module_documented():
    """模块文档要说明边界（避免后来者以为它会重启容器/动图状态）。"""
    src = (REPO / "backend/ctfagent/engine/escalation.py").read_text(encoding="utf-8")
    assert "不重启容器" in src or "不重启" in src
    assert "保持原状态" in src or "不动图" in src
