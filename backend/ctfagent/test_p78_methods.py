"""P78 方法卡：查到的打法必须过代码验收，才准进任务书。

为什么值得防回归：
问题不是"查不到"，而是"查回来的不一定是能用的"。rui-ctf-agent 的做法是专门一个
研究员角色查库 → 对着靶标核对 → 代码验收后才准进任务书（只要具体可执行的；
标"已核对"必须给工具返回原话；PoC 路径必须存在；去重限条数；交不上就什么都不带）。
依据 CRAKEN 2505.17107：知识注入要小量、对题、经核对（21.0%），不挑拣地混着塞
只剩 15.5%，且 72.7% 的生成内容没通过幻觉校验。

这里钉六件事：
1. 空泛描述（"可能存在注入"）被退回；有 curl/URL/参数/路径/k=v 的才收；
2. 标 verified 必须带 quote，且 quote 要能在最近工具输出里找到（对不上按未核对退回）；
3. 给了 poc 路径必须真实存在；
4. 同名去重、总量封顶；
5. 渲染成提示词片段时带 PoC 路径且限量；
6. 工具注册 + 验收结果逐条回给模型（收下/退回/跳过）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import methods as M  # noqa: E402


def _ws(tmp_path):
    return str(tmp_path / "ws")


def test_rejects_vague_and_accepts_concrete(tmp_path):
    ws = _ws(tmp_path)
    res = M.add(ws, [
        {"title": "可能有 SQL 注入", "steps": ["可能存在注入，试试看"]},
        {"title": "搜索接口 UNION 读表", "steps": [
            "GET /api/search?q=a' UNION SELECT 1,current_database(),version()-- ",
        ]},
    ])
    titles = [c["title"] for c in res["accepted"]]
    assert titles == ["搜索接口 UNION 读表"], res
    assert any("空泛" in r["reason"] for r in res["rejected"])


def test_verified_requires_quote_matching_output(tmp_path):
    ws = _ws(tmp_path)
    blob = "HTTP/1.1 200 OK\ncurrent_database(): sentinel\nversion(): PostgreSQL 16.15\n"
    res = M.add(ws, [
        {"title": "未带原话", "steps": ["curl -s 'http://t/?q=1'"], "verified": True},
        {"title": "原话对不上", "steps": ["curl -s 'http://t/?q=1'"], "verified": True,
         "quote": "这条原话根本不在工具输出里，纯属编的"},
        {"title": "原话对得上", "steps": ["curl -s 'http://t/?q=1'"], "verified": True,
         "quote": "current_database(): sentinel"},
    ], quote_blob=blob)
    # 2026-12-24 口径变更（T-Vuls F12）：verified 对不上**不整条退回**，降级成未核对照收。
    # 理由见 methods.validate 的注释：整条退回让研究院 7 次提交 0 条进卡。
    by_title = {c["title"]: c for c in res["accepted"]}
    assert set(by_title) == {"未带原话", "原话对不上", "原话对得上"}, res
    assert by_title["原话对得上"]["verified"] is True
    assert by_title["原话对得上"].get("downgraded") is None
    assert by_title["未带原话"]["verified"] is False
    assert "没给核对时的原话" in by_title["未带原话"]["downgraded"]
    assert by_title["原话对不上"]["verified"] is False
    assert "对不上" in by_title["原话对不上"]["downgraded"]
    assert res["rejected"] == []


def test_verified_fails_closed_when_evidence_read_failed(tmp_path):
    res = M.add(_ws(tmp_path), [{
        "title": "证据读取失败",
        "steps": ["checksec --file=./chall"],
        "verified": True,
        "quote": "RELRO: Full RELRO",
    }], quote_blob="")
    assert len(res["accepted"]) == 1, res
    card = res["accepted"][0]
    assert card["verified"] is False                       # 证据闸仍然关着
    assert "无法确认核对过程" in card["downgraded"]         # 但卡片本身保住
    assert res["rejected"] == []


def test_binary_crypto_and_forensics_commands_count_as_concrete(tmp_path):
    res = M.add(_ws(tmp_path), [
        {"title": "ROP 扫描", "steps": ["ROPgadget --binary ./chall"]},
        {"title": "流量分层", "steps": ["tshark -r capture.pcap -q -z io,phs"]},
        {"title": "格攻击求解", "steps": ["sage solve.sage"]},
    ])
    assert len(res["accepted"]) == 3, res


def test_workspace_relative_poc_path_is_accepted(tmp_path):
    ws = _ws(tmp_path)
    evidence = Path(ws) / "raw" / "probe.txt"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("HTTP 200 and normalization proof", encoding="utf-8")
    res = M.add(ws, [{
        "title": "归一化与编码组合绕过",
        "steps": ["curl -s 'http://target/public/%2e%2e/download?file=x'"],
        "poc": "raw/probe.txt",
    }])
    assert len(res["accepted"]) == 1, res
    assert res["accepted"][0]["poc"] == str(evidence)


def test_poc_path_must_exist(tmp_path):
    ws = _ws(tmp_path)
    real = "tools/cve.py"
    res = M.add(ws, [
        {"title": "真路径的 PoC", "steps": ["python3 tools/cve.py lookup --cve CVE-2021-44228"],
         "poc": real},
        {"title": "假路径的 PoC", "steps": ["python3 tools/cve.py lookup --cve X"], "poc": "nope/none.md"},
    ])
    assert [c["title"] for c in res["accepted"]] == ["真路径的 PoC"]
    assert any("路径不存在" in r["reason"] for r in res["rejected"])


def test_dedupe_by_title(tmp_path):
    ws = _ws(tmp_path)
    card = {"title": "JWT alg none 伪造", "steps": ["python3 jwt_tool.py <token> -X a"]}
    first = M.add(ws, [card])
    assert len(first["accepted"]) == 1
    again = M.add(ws, [dict(card, title="jwt ALG none 伪造 ")])
    assert again["accepted"] == [] and again["existing"], again


def test_cap_total_cards(tmp_path):
    ws = _ws(tmp_path)
    for i in range(M.MAX_CARDS + 4):
        M.add(ws, [{"title": f"打法 {i:02d}", "steps": [f"curl -s 'http://t/{i}'"]}])
    cards = M.load(ws)
    assert len(cards) == M.MAX_CARDS
    # 新的在、旧的被挤掉
    assert any("打法 15" in c["title"] for c in cards)


def test_render_lists_cards_with_poc(tmp_path):
    ws = _ws(tmp_path)
    M.add(ws, [{"title": "模板注入读文件",
                "steps": ["curl -s 'http://t/?name={{7*7}}'", "再打 {{''.__class__}}"],
                "poc": "tools/cve.py", "verified": False}])
    text = M.render(ws)
    assert "方法卡" in text and "模板注入读文件" in text and "curl -s" in text
    assert "PoC/原文：" in text and "tools/cve.py" in text
    assert M.render(str(tmp_path / "empty")) == ""


def test_stats(tmp_path):
    ws = _ws(tmp_path)
    M.add(ws, [{"title": "A 打法", "steps": ["curl -s http://t/"], "verified": False}])
    assert M.stats(ws) == {"total": 1, "verified": 0}


# ---------------------------------------------------------------------------
# 工具层
# ---------------------------------------------------------------------------


def _ctx(tmp_path):
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(project_id="p78", workspace_dir=_ws(tmp_path),
                       loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope))
    ctx.project = {"id": "p78", "config": {}}
    ctx.objective = "flag"
    return ctx


def test_tool_registered():
    from backend.ctfagent.agents import tools as T

    assert "submit_methods" in T.tool_names()
    names = [t._ctfagent_name for t in T.build_ctfagent_tools(_ctx(Path("/tmp")))]
    assert "submit_methods" in names, "定义在 tool_names 里但没注册进工具表（P70 那类坑）"


def test_tool_accepts_and_rejects(tmp_path):
    import asyncio

    from backend.ctfagent.agents import tools as T

    ctx = _ctx(tmp_path)
    Path(ctx.workspace_dir).mkdir(parents=True, exist_ok=True)
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    res = asyncio.run(tools["submit_methods"]({"methods": [
        {"title": "可执行打法", "steps": ["curl -s 'http://t/?q=1'"]},
        {"title": "空泛说法", "steps": ["这里可能有漏洞"]},
    ]}))
    text = res["content"][0]["text"]
    assert "收下" in text and "退回" in text
    # 部分收下不算失败：退回原因写在文本里，模型自己改
    assert not res.get("is_error")
    # 全部退回才算失败（模型必须改）
    res_all = asyncio.run(tools["submit_methods"]({"methods": [
        {"title": "全是空话", "steps": ["这里可能有漏洞，值得深入看看"]}]}))
    assert res_all.get("is_error") is True
    # 空参数
    res2 = asyncio.run(tools["submit_methods"]({}))
    assert res2.get("is_error") is True


def test_loop_methods_note_injects(tmp_path):
    """接线：loop 的 _methods_note 会把验收过的方法卡拼进指令。"""
    from backend.ctfagent.engine import loop as L

    ws = _ws(tmp_path)
    M.add(ws, [{"title": "SSTI 读文件", "steps": ["curl -s 'http://t/?name={{7*7}}'"]}])

    class _A:
        workspace_dir = ws

    text = L._methods_note(_A())
    assert "方法卡" in text and "SSTI 读文件" in text
    # 没有工作区/没有卡片时为空（不能给提示词塞空块）
    class _B:
        workspace_dir = ""
    assert L._methods_note(_B()) == ""
