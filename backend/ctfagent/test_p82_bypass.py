"""P82 首轮快攻片：借 rui-ctf-agent 的 bypass（协调者不指挥它）。

它的定位不是"多一个工人"，而是"一个不背协调职责、只管冲的执行者"：不写计划、
不做长报告、读入口→打题面功能→拿旗→写交接。rui 的依据是实测
「首轮做完的 27 道题中位数 3.4 分钟——简单的题一个人最快」。

这里钉四件事：
1. 角色存在且提示是"快攻"口吻（不规划、不做长报告）；
2. 首轮判据只在第 1 遍第一回合成立（第二轮起照常并行；附件题不适用）；
3. 首轮 fanout 被覆盖成只有 bypass；
4. 协调者那一轮收到"别下场、别改方向"的纪律。
"""
from __future__ import annotations

import sys
from types import SimpleNamespace
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_role_exists_and_prompt_is_fast_attack():
    from backend.ctfagent.agents.prompts import build_subagents

    # raw_capability=True：拿模板原文（不含按局面渲染的能力索引），才好量长度
    agents = build_subagents("flag", raw_capability=True)
    assert "bypass" in agents
    p = agents["bypass"]["prompt"]
    for kw in ("快攻", "不要写计划", "report_flag", "下一步"):
        assert kw in p, kw
    # 不能把方法论长文塞进去（rui 的 bypass 只有 29 行）
    assert len(p) < 1400, len(p)
    # 非夺旗赛道不需要它
    assert "bypass" not in build_subagents("getshell", raw_capability=True)


def test_first_turn_predicate():
    from backend.ctfagent.agents.prompts import bypass_first_turn as ok

    base = dict(enabled=True, pass_n=1, turn=1, completed_turn=0,
                allows_flag=True, no_scene=False)
    assert ok(**base) is True
    assert ok(**{**base, "pass_n": 2}) is False, "第二轮起照常并行"
    assert ok(**{**base, "turn": 2}) is False, "不是首回合"
    assert ok(**{**base, "no_scene": True}) is False, "附件题不是快攻场景"
    assert ok(**{**base, "allows_flag": False}) is False
    assert ok(**{**base, "enabled": False}) is False


def test_fanout_only_bypass_when_active(monkeypatch):
    from backend.ctfagent.agents.session import ProjectAgent
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "max_fanout_per_turn", 0, raising=False)

    class _A(ProjectAgent):
        def __init__(self):
            self._roles = ["bypass", "web-exploit", "recon"]
            self.objective = "flag"
            self.binary_mode = False
            self.benchmark_mode = True
            self.ctx = SimpleNamespace(fanout_roles=["bypass"])

    assert _A()._fanout_roles() == ["bypass"]


def test_lead_note_only_when_active():
    from backend.ctfagent.engine import loop as L

    on = SimpleNamespace(bypass_active=True)
    off = SimpleNamespace(bypass_active=False)
    assert "快攻片在打" in L._bypass_note(SimpleNamespace(ctx=on))
    assert "不要自己下场打洞" in L._bypass_note(SimpleNamespace(ctx=on))
    assert L._bypass_note(SimpleNamespace(ctx=off)) == ""
