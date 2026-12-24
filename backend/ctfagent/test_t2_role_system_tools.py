"""T2：worker 的 system 只列本角色真实可用工具（role_tool_names），不再塞全量工具名。

对应补丁 ``01-patches/T2_worker_tool_list.patch``：
    tools = ", ".join(role_tool_names(role, tool_names(self.objective)))
历史 bug 是 ``", ".join(tool_names(self.objective))`` —— 括号少一层、且不做角色过滤，
于是 reverse / protocol-model 这类窄角色也会看到 lead 的调度工具。
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "backend"))

from ctfagent.agents.session import ProjectAgent  # noqa: E402
from ctfagent.agents.tools import role_tool_names, tool_names  # noqa: E402

SESSION_PY = REPO / "backend" / "ctfagent" / "agents" / "session.py"
TOOLS_PREFIX = "可用工具："


def _find_role_system() -> ast.FunctionDef:
    tree = ast.parse(SESSION_PY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_role_system":
            return node
    raise AssertionError("session.py 里找不到 _role_system")


def _role_system_tool_calls() -> list[ast.Call]:
    """`_role_system` 函数体里以 role_tool_names 为被调用者的 Call。"""
    found: list[ast.Call] = []
    for node in ast.walk(_find_role_system()):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "role_tool_names":
                found.append(node)
    return found


class _FakeAgent:
    """只实现 _role_system 用到的属性/方法，避免拉起整个 ProjectAgent。"""

    objective = "web"
    workspace_dir = "/tmp/ws"
    _roles = {
        "recon": {"prompt": "<recon worker prompt>"},
        "reverse": {"prompt": "<reverse worker prompt>"},
        "web-exploit": {"prompt": "<web exploit worker prompt>"},
    }
    _worker_templates: dict[str, str] = {}

    def _render_worker_capability(self, role: str, prompt: str) -> str:
        return prompt

    def _output_lang(self) -> str:
        return "zh"


def _tools_rendered_for(role: str, objective: str = "web") -> list[str]:
    fake = _FakeAgent()
    fake.objective = objective
    text = ProjectAgent._role_system(fake, role)
    for line in text.splitlines():
        if line.startswith(TOOLS_PREFIX):
            body = line[len(TOOLS_PREFIX):].split("。", 1)[0]
            return [name.strip() for name in body.split(",") if name.strip()]
    raise AssertionError(f"system 里没有『{TOOLS_PREFIX}』行：{text[:200]}")


def test_role_system_calls_role_tool_names_with_two_args():
    """T2 正确版：role_tool_names(role, tool_names(self.objective))，括号不能少。"""
    calls = _role_system_tool_calls()
    assert len(calls) == 1, f"应恰好一次 role_tool_names 调用，实际 {len(calls)}"
    call = calls[0]
    assert len(call.args) == 2, "role_tool_names 必须收到 (role, available) 两个参数"
    role_arg, available_arg = call.args
    assert isinstance(role_arg, ast.Name) and role_arg.id == "role"
    assert isinstance(available_arg, ast.Call), "第二个参数应是 tool_names(...) 的返回值"
    assert isinstance(available_arg.func, ast.Name) and available_arg.func.id == "tool_names"
    assert len(available_arg.args) == 1
    obj = available_arg.args[0]
    assert isinstance(obj, ast.Attribute) and obj.attr == "objective"


def test_role_system_does_not_join_unfiltered_tool_names():
    """回归：不能再出现 `", ".join(tool_names(self.objective))` 这种全量直塞。"""
    src = SESSION_PY.read_text(encoding="utf-8")
    assert '", ".join(role_tool_names(role, tool_names(self.objective)))' in src
    assert '", ".join(tool_names(self.objective))' not in src


def test_recon_tools_are_filtered_subset_of_all_tools():
    everything = tool_names("web")
    expected = role_tool_names("recon", everything)
    assert _tools_rendered_for("recon") == expected
    assert set(expected) < set(everything), "recon 不该看到全量工具"
    rendered = _tools_rendered_for("recon")
    # lead 的调度工具不该下发到 worker
    assert "propose_intents" not in rendered
    assert "delegate" not in rendered


def test_narrow_roles_get_only_their_own_tools():
    everything = tool_names("web")
    reverse = _tools_rendered_for("reverse")
    protocol_style = role_tool_names("protocol-model", everything)
    assert reverse == role_tool_names("reverse", everything)
    assert set(reverse) <= set(protocol_style) | set(reverse)
    # reverse 只允许执行/会话/通用回写，不允许 mark_honeypot 这类侦察专用工具
    assert "mark_honeypot" not in reverse
    assert "run_cmd" in reverse


def test_lead_keeps_full_tool_list():
    everything = tool_names("web")
    assert _tools_rendered_for("lead") == everything
    assert role_tool_names("lead", everything) == everything


def test_role_filter_is_what_shrinks_the_prompt():
    everything = tool_names("web")
    for role in ("recon", "reverse", "web-exploit"):
        rendered = _tools_rendered_for(role)
        assert rendered, f"{role} 至少应有 run_cmd/note 这类工具"
        assert len(rendered) < len(everything)
