"""P72-B：卡住时的知识库提醒（engine/loop.py 的 _kb_nudge / _kb_nudge_logged）。

钉死的机制：
- `_kb_nudge`：连续 `settings.kb_nudge_stall_turns`（默认 2）轮没有新增图节点时，
  在回合指令里注入一条"先 `kb_search` 查一次"的**硬提醒**（不自动调用，决策权给主手）；
- `_kb_nudge_logged`：在提醒真的注入时，额外落一条 `log` 事件留痕。

为什么值得防回归：
- 2026-12-03 bctf2026 实测：模型在 thought 里反复说"该查知识库"，却从没调用
  kb_search —— 没有硬提醒时纪律只停在文本；
- 提醒是否真的注入过，此前 events 里**查不到任何痕迹**，"机制没生效"和
  "生效但没用"分不开，线上只能靠猜；
- 开关 `kb_nudge_stall_turns=0` 必须真的整体关闭（否则每轮都灌提醒）。

测试构造：`_analysis_stall` 的判据是 `agent.ctx` 上的三个私有游标
（`_stall_graph_n` / `_stall_turn` / `_stall_turns`）加上 `graph["nodes"]` 长度，
所以用 ``types.SimpleNamespace(ctx=SimpleNamespace())`` 当假 agent（SimpleNamespace
允许任意属性赋值，正好能承载这些游标），graph 只给 ``{"nodes": [...]}``；
每轮传更大的 ``turn`` 模拟回合推进，加节点模拟"有了新事实"。
事件侧用 ``monkeypatch.setattr(loop, "emit", fake)`` 抓调用，不写库。
"""
from __future__ import annotations

import asyncio
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.config import settings  # noqa: E402
from backend.ctfagent.engine import loop as loop_mod  # noqa: E402


def _fake_agent() -> types.SimpleNamespace:
    """假 agent：只有 _analysis_stall 需要的 .ctx 载体。"""
    return types.SimpleNamespace(ctx=types.SimpleNamespace())


def _graph(n_nodes: int) -> dict:
    return {"nodes": [{"id": f"n{i}"} for i in range(n_nodes)]}


def _advance(agent, graph, turns: int) -> list[str]:
    """从 turn=1 连续推进到 turn=turns，返回每轮的提醒文本。"""
    return [loop_mod._kb_nudge(agent, graph, t) for t in range(1, turns + 1)]


@pytest.fixture(autouse=True)
def _fixed_threshold(monkeypatch):
    """默认阈值固定成 2，不依赖 .env / 平台注入。"""
    monkeypatch.setattr(settings, "kb_nudge_stall_turns", 2)


def test_no_nudge_below_threshold():
    """连续无进展轮次 < 阈值：不提醒（第 1、2 轮）。"""
    agent = _fake_agent()
    out = _advance(agent, _graph(1), turns=2)
    assert out == ["", ""]


def test_nudge_fires_at_threshold_with_kb_search():
    """到阈值（第 3 轮 = 连续 2 轮无新增节点）：提醒且指明 kb_search。"""
    agent = _fake_agent()
    texts = _advance(agent, _graph(1), turns=3)
    assert texts[0] == "" and texts[1] == ""
    assert "kb_search" in texts[2]
    assert "提醒" in texts[2]


def test_same_turn_is_idempotent():
    """同一回合内重复取用只算一次，不重复累加 stall。"""
    agent = _fake_agent()
    loop_mod._kb_nudge(agent, _graph(1), 1)
    loop_mod._kb_nudge(agent, _graph(1), 2)
    first = loop_mod._kb_nudge(agent, _graph(1), 3)
    again = loop_mod._kb_nudge(agent, _graph(1), 3)
    assert first and first == again


def test_new_node_resets_stall():
    """图长出新节点 → 连续无进展计数清零，提醒停止。"""
    agent = _fake_agent()
    texts = _advance(agent, _graph(1), turns=3)
    assert "kb_search" in texts[2]
    # 第 4 轮图多了一个节点：有进展，不再提醒
    assert loop_mod._kb_nudge(agent, _graph(2), 4) == ""


def test_threshold_configurable(monkeypatch):
    """阈值抬到 3：第 3 轮（stall=2）不提醒，第 4 轮（stall=3）才提醒。"""
    monkeypatch.setattr(settings, "kb_nudge_stall_turns", 3)
    agent = _fake_agent()
    texts = _advance(agent, _graph(1), turns=4)
    assert texts[2] == ""
    assert "kb_search" in texts[3]


def test_zero_threshold_disables_everything(monkeypatch):
    """kb_nudge_stall_turns=0 → 整体关闭，任何轮次都不提醒。"""
    monkeypatch.setattr(settings, "kb_nudge_stall_turns", 0)
    agent = _fake_agent()
    assert all(t == "" for t in _advance(agent, _graph(1), turns=6))


def test_logged_emits_one_log_event_on_trigger(monkeypatch):
    """提醒触发时必须发出一条 log 事件，message 里点明"知识库"。"""
    calls: list[tuple] = []

    async def fake_emit(*args, **kwargs):
        calls.append((args, kwargs))
        return {}

    monkeypatch.setattr(loop_mod, "emit", fake_emit)
    agent = _fake_agent()
    # 先推进到阈值前一轮，避免同 turn 缓存干扰
    loop_mod._kb_nudge(agent, _graph(1), 1)
    loop_mod._kb_nudge(agent, _graph(1), 2)
    text = asyncio.run(loop_mod._kb_nudge_logged("p72", agent, _graph(1), 3))
    assert "kb_search" in text
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args[0] == "p72"
    assert args[1] == "log"
    assert "知识库" in args[2]["message"]
    assert args[2].get("level") == "info"


def test_logged_stays_silent_below_threshold(monkeypatch):
    """没触发提醒时不得发事件（否则 events 里会有"假注入"痕迹）。"""
    calls: list[tuple] = []

    async def fake_emit(*args, **kwargs):
        calls.append((args, kwargs))
        return {}

    monkeypatch.setattr(loop_mod, "emit", fake_emit)
    agent = _fake_agent()
    assert asyncio.run(loop_mod._kb_nudge_logged("p72", agent, _graph(1), 1)) == ""
    assert asyncio.run(loop_mod._kb_nudge_logged("p72", agent, _graph(1), 2)) == ""
    assert calls == []


def test_logged_returns_same_text_as_nudge(monkeypatch):
    """留痕版本不得改变提醒文本（只是多一条事件）。"""
    async def fake_emit(*args, **kwargs):
        return {}

    monkeypatch.setattr(loop_mod, "emit", fake_emit)
    agent_a, agent_b = _fake_agent(), _fake_agent()
    for a in (agent_a, agent_b):
        loop_mod._kb_nudge(a, _graph(1), 1)
        loop_mod._kb_nudge(a, _graph(1), 2)
    plain = loop_mod._kb_nudge(agent_a, _graph(1), 3)
    logged = asyncio.run(loop_mod._kb_nudge_logged("p72", agent_b, _graph(1), 3))
    assert plain == logged
