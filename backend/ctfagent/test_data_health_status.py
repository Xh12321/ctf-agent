"""数据健康状态：未加载(unavailable) 与 确实没命中 必须分开。

路线图阶段0第5项：知识/CVE 工具在数据缺失时如果只回"没命中"，模型会误以为
没有现成打法，转而手搓或重复试错——这是纯粹的浪费。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import kb as kb_mod  # noqa: E402
from backend.ctfagent import vuln as vuln_mod  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _tools():
    sc = Scope(targets=["t.example"], mode="strict")
    ctx = AgentContext(
        project_id="p-health",
        workspace_dir="/tmp/p-health-ws",
        loot_dir="/tmp/p-health-loot",
        scope=sc,
        guard=Guard(sc),
    )
    ctx.project = {"id": "p-health", "config": {}}
    ctx.objective = "flag"
    ctx.benchmark = {}
    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}


def test_kb_unavailable_is_distinct_from_no_match(monkeypatch) -> None:
    """数据目录全空 → unavailable；真实有数据但没命中 → 普通没命中。"""
    empty = {
        "data": REPO / "tools" / "__no_such_data__",
        "docs": REPO / "tools" / "__no_such_data__" / "docs",
        "cards": REPO / "tools" / "__no_such_data__" / "cards",
    }
    monkeypatch.setattr(kb_mod, "_kb_dirs", lambda: empty)
    monkeypatch.setattr(kb_mod, "_wp_index", lambda: {})

    res = kb_mod.kb_search("anything", kind="all", limit=3)
    assert res.get("ok") is False
    assert res.get("unavailable") is True
    assert res.get("reason")

    text = kb_mod.fmt_kb_result(res)
    assert "未加载" in text
    assert "不是检索没命中" in text
    # 不允许出现"没命中"这种会被误读成结论的措辞
    assert "知识库没命中" not in text


def test_kb_real_miss_is_not_reported_as_unavailable() -> None:
    """有数据但查不到 → 仍然是普通"没命中"，不能说成环境问题。"""
    res = kb_mod.kb_search("nonexistent-xyz-12345", kind="all", limit=3)
    assert res.get("unavailable") is not True
    text = kb_mod.fmt_kb_result(res)
    assert "未加载" not in text


def test_vuln_search_reports_unavailable(monkeypatch) -> None:
    """CVE 库未加载时，vuln_search 必须说明是环境问题。"""
    monkeypatch.setattr(vuln_mod, "available", lambda: False)
    monkeypatch.setattr(
        vuln_mod, "stats", lambda: {"files": 0, "cves": 0, "error": "missing data"},
    )
    tools = _tools()
    out = asyncio.run(tools["vuln_search"]({"query": "apache struts"}))
    text = out["content"][0]["text"]
    assert "未加载" in text
    assert "不是检索没命中" in text
    assert out.get("is_error") is True


def test_vuln_search_still_works_when_available(monkeypatch) -> None:
    monkeypatch.setattr(vuln_mod, "available", lambda: True)
    tools = _tools()
    out = asyncio.run(tools["vuln_search"]({"query": "apache struts"}))
    text = out["content"][0]["text"]
    assert "未加载" not in text
