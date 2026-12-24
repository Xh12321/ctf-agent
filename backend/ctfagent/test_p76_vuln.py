"""P76 vuln_search：指纹/组件/CVE → 本地现成的 CVE 与 PoC。

为什么值得防回归：
镜像里本来就有 5750 条 nuclei 模板 + 3843 份 PoC 文档（tools/cve.py 建了索引，
3836 个 CVE 编号），但 agent 一直够不着——"看到 Spring Boot Actuator"和"本地有现成
利用链"之间没有路由。rui-ctf-agent 的 vuln_search 就是这一层；依据：
Decoupling Reconnaissance and Exploitation 2606.25332（给了准确漏洞信息利用率
最高 90%）、LLM Agents can Autonomously Exploit One-day 2404.08144（给 CVE 描述 87%，
不给 7%）。

这里钉四件事：
1. 按产品名查得到、按 CVE 号查得到，返回的 PoC 路径**真的存在**；
2. 噪声查询（打错词）返回空而不是硬凑 topn（cve.lookup 本身永远返回 topn，
   实测噪声 0.17~0.19 分、真命中 0.43+，所以有 MIN_SCORE=0.25 的门槛）；
3. 索引在进程内缓存，第二次查询不再重新加载 9MB JSON；
4. 工具注册进实际工具表（P70 那类坑）+ 空参数给明确错误。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import vuln  # noqa: E402

def _vuln_kb_available() -> bool:
    try:
        from backend.ctfagent import vuln
        return int((vuln.stats() or {}).get("files") or 0) > 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _vuln_kb_available(),
    reason="镜像里的漏洞情报库（tools/cve.py + nuclei_kit 索引数据）不在这份 checkout 里",
)


def test_index_available():
    st = vuln.stats()
    assert st["files"] > 1000, st
    assert st["cves"] > 100, st


def test_search_by_product_returns_real_paths():
    res = vuln.search(query="weblogic", topn=3)
    assert res, "库里明明有 weblogic 的模板"
    for r in res:
        assert r["name"]
        p = REPO / r["path"]
        assert p.exists(), r["path"]


def test_search_by_cve():
    res = vuln.search(cve="CVE-2021-44228", topn=2)
    assert res, "Log4j2 的 CVE 在库里"
    assert any("CVE-2021-44228" in r["cves"] for r in res)
    assert any((REPO / r["path"]).exists() for r in res)


def test_noise_query_returns_empty():
    assert vuln.search(query="zzzz-not-exist-xyz") == [], (
        "噪声查询被硬凑出 topn 条，模型会照着一堆无关 PoC 打"
    )


def test_second_query_is_cached():
    vuln.search(query="spring boot", topn=2)  # 预热
    t0 = time.perf_counter()
    vuln.search(query="spring boot", topn=2)
    assert time.perf_counter() - t0 < 1.5, "索引应该在进程内缓存，不该每次重读 9MB"


def test_fmt_has_paths_and_cves():
    text = vuln.fmt(vuln.search(query="weblogic", topn=2), query="weblogic")
    assert "PoC/模板" in text and "weblogic" in text.lower()


def test_fmt_empty_query_explains():
    text = vuln.fmt([], query="zzzz")
    assert "没查到" in text and "CVE" in text


# ---------------------------------------------------------------------------
# 工具层
# ---------------------------------------------------------------------------


def _ctx():
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(project_id="p76_vuln", workspace_dir="", loot_dir="", scope=scope,
                       guard=Guard(scope))
    ctx.project = {"id": "p76_vuln", "config": {}}
    ctx.objective = "flag"
    return ctx


def test_tool_registered_and_listed():
    from backend.ctfagent.agents import tools as T

    assert "vuln_search" in T.tool_names()
    names = [t._ctfagent_name for t in T.build_ctfagent_tools(_ctx())]
    assert "vuln_search" in names, "定义在 tool_names 里但没注册进工具表（P70 那类坑）"


def test_tool_requires_query_or_cve():
    import asyncio

    from backend.ctfagent.agents import tools as T

    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(_ctx())}
    res = asyncio.run(tools["vuln_search"]({}))
    assert res["is_error"] is True
    assert "query" in res["content"][0]["text"]


def test_tool_returns_hits():
    import asyncio

    from backend.ctfagent.agents import tools as T

    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(_ctx())}
    res = asyncio.run(tools["vuln_search"]({"query": "weblogic", "limit": 2}))
    text = res["content"][0]["text"]
    assert "PoC" in text and ("CVE-" in text or "WebLogic" in text)
