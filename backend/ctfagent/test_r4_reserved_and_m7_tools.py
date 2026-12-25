"""R4 预留槽 token 化 + M7 工具合并（2026-12-12）。

## R4：`_RESERVED` 原来是 `list[tuple]`

释放时 `.remove(rec)` + `except ValueError: pop(0)`：
- 同角色并发两条相同 `(project, role)` 时，可能删掉**别人的**那条；
- 兜底 `pop(0)` 更是直接抢别的项目的预留 → 下一步就超出全局/项目上限。

改成按自增 token 的 dict：按值精确找键释放，找不到就什么都不做。

## M7：lead 33 个工具 ≈ 8k tok/回合

lead 的职责是判断与派工，不是自己下场。合并开关（默认关）把
`payload_probe / sensitive_api_probe / interactive_session / oob_session /
sweep_host / fscan_run / lan_sweep / channel_request / relay_http` 从 lead 面上拿掉，
**工人工具面完全不变**（这是安全性的关键：改坏工人等于改坏做题能力）。

实测：lead 33 → 24 工具，约 **省 2,248 tok/回合**；web-exploit/recon 省 0。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import pi_runtime as PR  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents.tools import (  # noqa: E402
    _LEAD_COMPACT_KEEP,
    mcp_tool_defs,
    mcp_tool_map,
)
from backend.ctfagent.config import settings  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(pid="p_m7_test"):
    ws = tempfile.mkdtemp()
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    return AgentContext(project_id=pid, workspace_dir=ws,
                        loot_dir=os.path.join(ws, "loot"), scope=sc, guard=Guard(sc))


def _names(role, ctx=None):
    ctx = ctx or _ctx()
    return [d["name"] for d in mcp_tool_defs(ctx, role=role)]


# ---------------------------------------------------------------- R4

def test_reserved_is_token_dict():
    assert isinstance(PR._RESERVED, dict), "还是 list，`.remove` 会删到别人的预留"


def test_release_removes_exactly_one_match():
    PR._RESERVED.clear()
    PR._RESERVED[101] = ("p1", "recon")
    PR._RESERVED[102] = ("p1", "recon")
    PR._release_reservation(("p1", "recon"))
    assert len(PR._RESERVED) == 1, "一次释放删了不止一条"
    assert list(PR._RESERVED)[0] in (101, 102)


def test_release_missing_does_not_steal_other_project():
    PR._RESERVED.clear()
    PR._RESERVED[201] = ("other-project", "recon")
    PR._release_reservation(("p1", "recon"))
    assert 201 in PR._RESERVED, "找不到自己的预留时抢了别人的槽"
    PR._RESERVED.clear()


def test_release_is_exact_by_project_and_role():
    PR._RESERVED.clear()
    PR._RESERVED[301] = ("p1", "web-exploit")
    PR._RESERVED[302] = ("p1", "recon")
    PR._release_reservation(("p1", "recon"))
    assert 301 in PR._RESERVED and 302 not in PR._RESERVED
    PR._RESERVED.clear()


# ---------------------------------------------------------------- M7

def test_compact_off_keeps_everything(monkeypatch):
    monkeypatch.setattr(settings, "lead_tool_compact", False, raising=False)
    names = _names("lead")
    assert "payload_probe" in names and "lan_sweep" in names
    # 33 → 34：2026-12-24 新增 entry_probe（开局四连合一）。这个数故意钉住：
    # 每多一条工具，每次调用都要多背 schema token，加工具必须是决定而不是顺手。
    assert len(names) == 34, f"默认行为变了：{len(names)}"


def test_compact_on_trims_only_lead(monkeypatch):
    monkeypatch.setattr(settings, "lead_tool_compact", True, raising=False)
    lead = set(_names("lead"))
    assert len(lead) == len(_LEAD_COMPACT_KEEP) or len(lead) <= 24
    for heavy in ("payload_probe", "sensitive_api_probe", "interactive_session",
                  "oob_session", "sweep_host", "fscan_run", "lan_sweep",
                  "channel_request", "relay_http"):
        assert heavy not in lead, f"重活工具没拿掉：{heavy}"


def test_compact_on_keeps_essential_lead_tools(monkeypatch):
    monkeypatch.setattr(settings, "lead_tool_compact", True, raising=False)
    lead = set(_names("lead"))
    for need in ("delegate", "report_flag" if "report_flag" in lead else "report_shell",
                 "add_node", "add_edge", "run_cmd", "http_request",
                 "kb_search", "write_handoff", "note"):
        assert need in lead, f"lead 关键工具被裁掉了：{need}"


def test_compact_on_does_not_touch_workers(monkeypatch):
    ctx = _ctx()
    before = {r: _names(r, ctx) for r in ("web-exploit", "recon", "rce-hunt", "research")}
    monkeypatch.setattr(settings, "lead_tool_compact", True, raising=False)
    after = {r: _names(r, ctx) for r in ("web-exploit", "recon", "rce-hunt", "research")}
    for r in before:
        assert before[r] == after[r], f"{r} 的工具面被改了（等于改坏做题能力）"


def test_compact_map_matches_defs(monkeypatch):
    """defs 与 map 必须一致：否则模型看不到却能调，契约就乱了。"""
    monkeypatch.setattr(settings, "lead_tool_compact", True, raising=False)
    ctx = _ctx()
    defs = {d["name"] for d in mcp_tool_defs(ctx, role="lead")}
    assert set(mcp_tool_map(ctx, role="lead")) == defs


def test_compact_saves_measurable_tokens(monkeypatch):
    ctx = _ctx()
    monkeypatch.setattr(settings, "lead_tool_compact", False, raising=False)
    before = len(json.dumps(mcp_tool_defs(ctx, role="lead"), ensure_ascii=False))
    monkeypatch.setattr(settings, "lead_tool_compact", True, raising=False)
    after = len(json.dumps(mcp_tool_defs(ctx, role="lead"), ensure_ascii=False))
    saved = (before - after) // 3
    assert saved >= 1500, f"省得太少，不值得这个改动：约 {saved} tok"
