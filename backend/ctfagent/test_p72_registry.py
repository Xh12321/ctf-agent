"""P72-E：工具注册表完整性（防 P70 那种"定义了但没注册"的坑）。

钉死的机制：``tool_names()`` 是引擎告诉模型的"可用工具清单"，而
``build_ctfagent_tools()`` 里 ``tools = [...]`` 是**手工维护**的实际注册列表。
两者一旦不同步，模型就永远看不到某个工具（P70 实测：intel_share / intel_read /
payload_probe / kb_search 只在 tool_names 里列了，实际清单只有 19 个）。

为什么值得防回归：这是"静默失效"——不报错、测试不红、只是模型调不到；
而且新工具定义（@tool 装饰的函数）加了忘注册，代码看着完全正常。
旧 test_p70 只对 ``tools = [`` 源码文本做子串断言，重构列表写法就会误报/漏报，
这里改成真正调用 ``build_ctfagent_tools`` 比较函数对象上的 ``_ctfagent_name``。

测试构造：两个最小 AgentContext（Same scope/guard，``project={"config": {}}``）：
- objective="flag" → 清单含 report_flag/request_hint，不含内网扫描三件套；
- 默认 objective（getshell）→ 清单含 fscan_run/lan_sweep/channel_request，不含夺旗两件套。
两次构造的并集应恰好等于 ``tool_names()`` 的全部 35 个名字，
这样每个工具定义都能被检查到 name/description/inputSchema 三要素。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents.tools import build_ctfagent_tools, tool_names  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

KEY_TOOLS = ("intel_share", "intel_read", "payload_probe", "kb_search", "relay_http", "oob_session")
# 受局面/目标门控、不同 objective 下允许缺失的工具
FLAG_ONLY = {"report_flag", "request_hint"}
INTERNAL_ONLY = {"fscan_run", "lan_sweep", "channel_request", "relay_http"}


def _ctx(objective: str) -> AgentContext:
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="p72_registry",
        workspace_dir="/tmp",
        loot_dir="/tmp",
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {"config": {}}
    ctx.objective = objective
    return ctx


def _built(objective: str) -> dict[str, object]:
    return {t._ctfagent_name: t for t in build_ctfagent_tools(_ctx(objective))}


def test_tool_names_count_and_key_tools():
    """无 objective 时清单共 36 条，且包含 P69/P67/P75 新增的工具。

    2026-12-24：35 → 36，新增 `entry_probe`（开局四连合并成一次调用）。
    这个数字是**故意钉住**的：工具清单每加一条，每次调用的 schema 都要多背上百 token，
    所以加工具必须是决定，不是顺手。
    """
    names = tool_names()
    assert len(names) == 36, names
    assert len(set(names)) == len(names), "工具名不得重复"
    for name in KEY_TOOLS:
        assert name in names, f"{name} 不在 tool_names() 里"


def test_build_matches_tool_names_for_flag_objective():
    """objective=flag 时，实际注册集合必须与 tool_names('flag') 完全一致。

    这正是 P70 的 bug 类型：tool_names 有、手动 tools=[...] 列表没加。
    """
    names = tool_names("flag")
    built = _built("flag")
    assert set(built) == set(names), (
        f"tool_names 列了但没注册: {sorted(set(names) - set(built))}；"
        f"注册了但 tool_names 没列: {sorted(set(built) - set(names))}"
    )


def test_build_subset_of_full_tool_names():
    """默认 objective 下注册的只能是全量清单的子集，缺失的只允许是被门控的夺旗工具。"""
    built = _built("getshell")
    full = set(tool_names())
    assert set(built) <= full, f"注册了 tool_names() 之外的: {sorted(set(built) - full)}"
    missing = full - set(built)
    assert missing <= FLAG_ONLY, f"非夺旗工具丢了注册: {sorted(missing - FLAG_ONLY)}"
    assert INTERNAL_ONLY <= set(built)


def test_all_tool_defs_have_schema_and_meaningful_description():
    """每个工具定义的 name/description/inputSchema 齐全，描述非空且 >10 字。"""
    built = {}
    built.update(_built("flag"))
    built.update(_built("getshell"))
    assert set(built) == set(tool_names()), (
        f"两次构造没能覆盖全部工具定义: {sorted(set(tool_names()) - set(built))}"
    )
    for name, fn in built.items():
        assert name and isinstance(name, str)
        desc = getattr(fn, "_ctfagent_description", "")
        schema = getattr(fn, "_ctfagent_schema", None)
        assert desc and len(desc) > 10, f"{name} 描述为空或过短（模型不会调用）: {desc!r}"
        assert isinstance(schema, dict), f"{name} inputSchema 缺失"
        assert schema.get("type") == "object", f"{name} inputSchema 不是 object"
        assert isinstance(schema.get("properties"), dict), f"{name} 没有 properties"
