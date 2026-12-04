"""P86 知识库自动供给：代码按局面查库并注入，不等模型自己调工具。

为什么：实测 12 道真实题（1panel 面板、TCP pwn、JS 沙箱、反序列化白名单、WAF 自定义过滤）
里模型自己调 `kb_search` / `vuln_search` **0 次**。提示词路线（P71/P76/P78）无效，
而 P77/P78 证明"代码查完直接拼进指令"有效。

钉五件事：
1. 题面技术词能命中战术卡，且给的是**真实存在**的文件路径；
2. 产品指纹（开局探测的 Server）能命中已知漏洞 + 本地 PoC 路径；
3. 已注入过的路径不重复注入（seen 去重）；
4. 没有信号时返回空（不乱注水）；
5. loop 钩子：信号不变不重复注入、注入时落日志。
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import knowledge as K  # noqa: E402


def test_tech_keywords():
    techs = K.techs_of("某站点在前端入口部署了 Web 防护设备过滤恶意输入，后端存在反序列化漏洞")
    assert any("waf" in t for t in techs), techs
    assert any("反序列化" in t for t in techs), techs


def test_products_from_graph():
    graph = {"nodes": [
        {"title": "10.0.0.5:8080 TrustDesk/2.1", "detail": "HTTP 200 Server TrustDesk/2.1 Python/3.14"},
        {"title": "10.0.0.5:80 nginx/1.24", "detail": "Server nginx/1.24.0"},
    ]}
    prods = K.products_of(graph)
    assert "trustdesk" in prods
    assert "nginx" not in prods, "通用服务器不算产品指纹"


def test_cards_have_real_paths():
    cards = K.pick_cards(["waf 绕过", "反序列化"], limit=2)
    assert cards, "战术卡应该能命中"
    for c in cards:
        assert (REPO / c["path"]).exists(), c


def test_vulns_have_real_paths():
    vs = K.pick_vulns(["weblogic"], limit=1)
    assert vs, "weblogic 应该有本地漏洞情报"
    for v in vs:
        assert (REPO / v["path"]).exists(), v
        assert v["title"]


def test_build_dedupes_and_is_empty_without_signals():
    text, items = K.build({"config": {"description": "一个反序列化白名单服务"}}, None, seen=set())
    assert items and "知识库" in text
    seen = {i["path"] for i in items}
    _, again = K.build({"config": {"description": "一个反序列化白名单服务"}}, None, seen=seen)
    # 去重按**路径**：同一批不重复；同类还有别的卡时可以继续命中（后面的回合还能补充）
    assert not ({i["path"] for i in again} & seen), "注入过的路径不该重复注入"
    empty, none = K.build({"config": {"description": "一个普通页面"}}, None, seen=set())
    assert none == []


def test_signature_changes_with_signals():
    a = K.signature({"config": {"description": "一个反序列化白名单服务"}}, None)
    b = K.signature({"config": {"description": "一个普通页面"}}, None)
    assert a != b


def test_loop_note_injects_once_and_logs(monkeypatch):
    import asyncio
    from backend.ctfagent import db as db_mod
    from backend.ctfagent.engine import loop as L

    async def _scenario():
        d = db_mod.Database("/tmp/p86.db")
        await d.connect()
        for name, mod in list(sys.modules.items()):
            if name.startswith("backend.ctfagent") and isinstance(getattr(mod, "db", None), db_mod.Database):
                mod.db = d
        agent = SimpleNamespace(ctx=SimpleNamespace(), project_id="p86")
        proj = {"id": "p86", "config": {"description": "在线 Python 沙箱执行服务，存在沙箱逃逸"}}
        first = await L._knowledge_note(proj, "p86", agent, "run1", None)
        second = await L._knowledge_note(proj, "p86", agent, "run1", None)
        logs = await d.fetchall(
            "SELECT payload FROM events WHERE project_id='p86' AND type='log'")
        await d.close()
        return first, second, logs

    first, second, logs = asyncio.new_event_loop().run_until_complete(_scenario())
    assert "知识库" in first, first[:200]
    assert second == "", "同一信号不该重复注入"
    assert any("知识库自动命中" in (r["payload"] or "") for r in logs)
