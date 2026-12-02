"""P67-F1 探索轮次上限回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_explore_steps_counter():
    """explore_steps 是 ctx 上的可变 dict（按目标累计探索请求数）。"""
    src = (REPO / "backend/ctfagent/agents/context.py").read_text(encoding="utf-8")
    assert "explore_steps: dict = field(default_factory=dict)" in src


def test_config_and_wiring():
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "explore_steps_per_target: int = 20" in cfg
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "探索轮次提醒" in tools
    assert "explore_steps" in tools
