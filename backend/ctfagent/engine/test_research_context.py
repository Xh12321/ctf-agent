"""研究 stall 只计算有意义进展，不被 recon 信息噪声刷掉。"""
from types import SimpleNamespace

from backend.ctfagent.engine.loop import _research_progress_keys, _set_research_context


def _agent():
    return SimpleNamespace(ctx=SimpleNamespace(flags_correct=0))


def test_recon_noise_does_not_reset_research_stall_but_credential_resets():
    agent = _agent()
    graph = {"nodes": [{"type": "service", "key": "svc:80", "title": "HTTP"}]}
    _set_research_context(agent, graph, 1, 1)
    assert agent.ctx.research_stall == 0  # 首个有效服务建立基线

    graph["nodes"].append({"type": "info", "key": "info:1", "title": "扫描说明"})
    _set_research_context(agent, graph, 2, 1)
    assert agent.ctx.research_stall == 0  # 第一轮无有效新增，尚未到阈值

    graph["nodes"].append({"type": "behavior", "key": "behavior:2", "title": "更多扫描输出"})
    _set_research_context(agent, graph, 3, 1)
    assert agent.ctx.research_stall == 2  # 信息噪声不阻断研究

    graph["nodes"].append({"type": "credential", "key": "cred:admin", "title": "admin"})
    _set_research_context(agent, graph, 4, 1)
    assert agent.ctx.research_stall == 0  # 真突破立即重置


def test_unverified_nodes_and_repeated_info_are_not_progress():
    agent = _agent()
    graph = {"nodes": [{"type": "credential", "key": "cred:fake", "tags": ["unverified"]}]}
    assert _research_progress_keys(agent, graph) == set()
    graph["nodes"].append({"type": "info", "key": "info:repeat"})
    _set_research_context(agent, graph, 1, 2)
    assert agent.ctx.research_stall == 0
    _set_research_context(agent, graph, 2, 2)
    assert agent.ctx.research_stall == 0
    _set_research_context(agent, graph, 3, 2)
    assert agent.ctx.research_stall == 2


def test_correct_flag_resets_progress_baseline():
    agent = _agent()
    graph = {"nodes": []}
    _set_research_context(agent, graph, 1, 1)
    _set_research_context(agent, graph, 2, 1)
    assert agent.ctx.research_stall == 0
    _set_research_context(agent, graph, 3, 1)
    assert agent.ctx.research_stall == 2
    agent.ctx.flags_correct = 1
    _set_research_context(agent, graph, 4, 1)
    assert agent.ctx.research_stall == 0
    assert "platform-flags:1" in _research_progress_keys(agent, graph)
