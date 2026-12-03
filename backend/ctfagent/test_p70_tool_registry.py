"""P70 回归：所有 tool_names 里列出的工具都必须真的注册进 MCP 工具表。

2026-12-03 实测踩到：intel_share / intel_read / payload_probe / kb_search
在 tool_names() 里列了，但 build_ctfagent_tools() 里的 tools 列表是手工维护的，
新工具只定义没加进列表 → 实际清单只有 19 个，主手根本调不到。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_new_tools_registered_in_mcp_list():
    """MCP 实际注册的工具必须包含 tool_names() 列出的全部名字。"""
    import inspect

    from backend.ctfagent.agents import tools as T

    src = inspect.getsource(T.build_ctfagent_tools)
    # 找出 tools = [ ... ] 那一段
    start = src.index("tools = [")
    end = src.index("]", start)
    block = src[start:end]
    for name in ("intel_share", "intel_read", "payload_probe", "kb_search"):
        assert name in block, f"{name} 没进 build_ctfagent_tools 的 tools 列表"


def test_tool_names_contains_new_tools():
    from backend.ctfagent.agents.tools import tool_names

    ns = tool_names("flag")
    for name in ("intel_share", "intel_read", "payload_probe", "kb_search"):
        assert name in ns, name


def test_tools_list_matches_defs():
    """build_ctfagent_tools 返回的工具名集合 ⊇ tool_names('flag')。"""
    from backend.ctfagent.agents import tools as T
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    _scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="p_x", workspace_dir="/tmp", loot_dir="/tmp",
        scope=_scope, guard=Guard(_scope),
    )
    ctx.project = {"config": {}}
    ctx.objective = "flag"
    built = T.build_ctfagent_tools(ctx)
    names = {t._ctfagent_name for t in built}
    missing = [n for n in T.tool_names("flag") if n not in names]
    # fscan_run/lan_sweep/channel_request 受局面门控，允许缺
    missing = [m for m in missing if m not in ("fscan_run", "lan_sweep", "channel_request", "request_hint")]
    assert not missing, f"tool_names 列了但没注册: {missing}"
