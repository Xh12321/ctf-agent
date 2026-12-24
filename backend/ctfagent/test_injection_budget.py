"""注入块字数上限回归（2026-12-12，审计报告 §7.1 建议）。

## 为什么

九段注入是按回合付钱的。`run_report` 实测 p103 平均 974 字、最大 1,584 字，
看起来还好——但平均/最大是**真实数据**的统计，不是**上限**。
审计说的"防止哪天有人加第 12 段把指令顶爆"是对的：没有任何东西阻止单段无界增长。

写这条测试时当场发现一段真的没上限：`memory/family.py` 的 M9 渲染，
5 张卡就能长到 **1,642 字**（已修，加 `max_chars=600`）。

## 本文件锁死

构造"最坏情况"（超大快照 / 多节点 / 多卡 / 长理由）逐段渲染，断言：
1. 每一段都 ≤ 自己的上限；
2. 九段里会出现的那几段**合计** ≤ 2,600 字（留出真实余量，但挡住无界增长）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.intent_seed import render_seeds, seed_intents  # noqa: E402
from backend.ctfagent.agents.observer import format_note as observer_note  # noqa: E402
from backend.ctfagent.agents.refuter import render_note as refuter_note  # noqa: E402
from backend.ctfagent.agents.stoploss import stop_note  # noqa: E402
from backend.ctfagent.checkpoint import render_note as checkpoint_note  # noqa: E402
from backend.ctfagent.memory.family import render_family_lessons  # noqa: E402

TOTAL_BUDGET = 2600


def _worst_case_parts() -> dict[str, str]:
    big_cp = {
        "pass_n": 3,
        "flags": [f"flag{i}" for i in range(20)],
        "shells": ["x" * 100] * 10,
        "creds": ["y" * 100] * 10,
        "open_intents": ["z" * 200] * 8,
        "excluded": [{"fp": "f" * 200, "n": 9}] * 5,
        "graph": {f"t{i}": i for i in range(20)},
    }
    nodes = [{"key": f"svc:80/http@10.0.0.{i}", "type": "service",
              "tags": ["apache", "php", "tomcat"]} for i in range(20)]
    nodes += [{"key": f"n{i}", "type": "credential", "tags": ["credential"]} for i in range(10)]
    nodes += [{"key": "fh", "type": "foothold", "tags": ["foothold"]}]
    nodes += [{"key": f"d{i}", "type": "danger", "tags": ["sqli"]} for i in range(10)]
    nodes += [{"key": "int", "type": "target", "tags": ["internal"]}]
    return {
        "checkpoint": checkpoint_note(big_cp),
        "seeds": render_seeds(seed_intents(nodes, open_intents=[],
                                           flags_found=1, flags_needed=5)),
        "refuter": refuter_note({"verdict": "weak", "why": "w" * 300, "need": "n" * 300},
                                {"title": "t" * 80}),
        "observer": observer_note({"verdict": "loop", "advice": "a" * 300}, hits=1),
        "stoploss": stop_note({"kinds": {"denied": 9}, "repeat_count": 9,
                               "top_kind": "denied", "top_path": "/x" * 50},
                              min_kind=3, min_repeat=3),
        "family": render_family_lessons([
            {"own": True, "shared": ["apache", "php"], "do": ["x" * 60] * 3,
             "chain": "c" * 300, "avoid": ["y" * 60] * 2} for _ in range(5)
        ]),
    }


def test_each_block_has_its_own_cap():
    parts = _worst_case_parts()
    caps = {"checkpoint": 700, "seeds": 420, "refuter": 360,
            "observer": 400, "stoploss": 400, "family": 600}
    for name, text in parts.items():
        assert len(text) <= caps[name], f"{name} 段超出上限：{len(text)} > {caps[name]}"


def test_total_injection_budget():
    parts = _worst_case_parts()
    total = sum(len(v) for v in parts.values())
    assert total <= TOTAL_BUDGET, (
        f"注入合计 {total} 字，超过预算 {TOTAL_BUDGET}；"
        "加了新段落就给每段设上限，或合并同类注入"
    )


def test_family_render_regression_no_unbounded_growth():
    """回归：M9 渲染原来没有上限，5 张卡就能到 1,642 字。"""
    long_cards = [
        {"own": True, "shared": ["apache", "php"], "do": ["x" * 60] * 3,
         "chain": "c" * 300, "avoid": ["y" * 60] * 2} for _ in range(10)
    ]
    assert len(render_family_lessons(long_cards)) <= 600
