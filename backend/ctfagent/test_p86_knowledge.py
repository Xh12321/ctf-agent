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
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import re  # noqa: E402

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
    require_vuln_kb()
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


def test_loop_note_injects_once_and_logs(monkeypatch, tmp_path):
    import asyncio
    from backend.ctfagent import db as db_mod
    from backend.ctfagent.engine import loop as L

    async def _scenario():
        d = db_mod.Database(str(tmp_path / "p86.db"))
        await d.connect()
        for name, mod in list(sys.modules.items()):
            if name.startswith("backend.ctfagent") and isinstance(getattr(mod, "db", None), db_mod.Database):
                mod.db = d
        agent = SimpleNamespace(ctx=SimpleNamespace(), project_id="p86")
        proj = {"id": "p86", "config": {"description": "在线 Python 沙箱执行服务，存在沙箱逃逸"}}
        lead = await L._knowledge_note(proj, "p86", agent, "run1", None, turn=1)
        worker = await L._knowledge_note(proj, "p86", agent, "run1", None, turn=1)
        next_turn = await L._knowledge_note(proj, "p86", agent, "run1", None, turn=2)
        logs = await d.fetchall(
            "SELECT payload FROM events WHERE project_id='p86' AND type='log'")
        await d.close()
        return lead, worker, next_turn, logs

    lead, worker, next_turn, logs = asyncio.new_event_loop().run_until_complete(_scenario())
    assert "知识库" in lead, lead[:200]
    assert worker == lead, "同一回合的执行 worker 必须拿到同一份知识"
    assert next_turn == "", "下一回合不该重复注入同一信号"
    assert sum("知识库自动命中" in (r["payload"] or "") for r in logs) == 1


# ---------------------------------------------------------------------------
# P88 显式"技术 → 卡"映射（相关性）
# ---------------------------------------------------------------------------


def test_js_sandbox_gets_js_card_not_pickle():
    """实测教训：JS 沙箱题曾命中 CD-178（Python pickle jail），是错线索。"""
    _, items = K.build({"config": {"description": "在线 JavaScript 脚本执行服务，脚本在隔离的执行上下文中运行"}},
                       None, seen=set())
    assert items, "应该有命中"
    assert "pickle" not in items[0]["title"].lower(), items[0]
    assert "js" in items[0]["title"].lower() or "javascript" in items[0]["title"].lower(), items[0]


def test_waf_and_deserialization_cards_are_on_point():
    _, waf = K.build({"config": {"description": "前端入口部署了 Web 防护设备过滤恶意输入"}}, None, seen=set())
    assert any("waf" in i["title"].lower() for i in waf), waf
    _, deser = K.build({"config": {"description": "接收客户端上传的序列化对象并在服务端还原处理"}}, None, seen=set())
    assert any("unpickler" in i["title"].lower() or "反序列化" in i["title"] for i in deser), deser


def test_card_index_covers_playbooks():
    idx = K.card_index()
    assert len(idx) >= 70, len(idx)
    assert all(i["path"].endswith(".md") for i in idx)
    assert any("cd-117" in i["slug"] for i in idx)


# ---------------------------------------------------------------------------
# P89 按服务选字典（内网横向）
# ---------------------------------------------------------------------------


def test_services_of_detects_ports_and_banners():
    graph = {"nodes": [
        {"title": "172.19.0.3:22 ssh", "detail": "SSH-2.0-OpenSSH_8.9p1"},
        {"title": "172.18.0.2:6379", "detail": "redis 6.0"},
        {"title": "172.18.0.4:8080 panel", "detail": "Flask/gunicorn"},
    ]}
    svcs = K.services_of(graph)
    assert {"ssh", "redis", "panel"} <= set(svcs), svcs


def test_creds_hint_points_to_real_wordlists():
    require_wordlists()
    text = K.creds_hint(["ssh", "redis"])
    assert "hydra" in text and "ctf_creds.txt" in text
    for path in re.findall(r"tools/wordlists/[\w./-]+", text):
        assert (REPO / path).exists(), path


def test_build_includes_service_hint_and_dedupes():
    graph = {"nodes": [{"title": "10.0.0.9:22", "detail": "OpenSSH_8.9"}]}
    proj = {"config": {"description": "企业内网多主机渗透"}}
    text, items = K.build(proj, graph, seen=set())
    assert "按服务选字典" in text, text[:200]
    assert any(i["kind"] == "svc" for i in items)
    seen = {i["path"] for i in items}
    _, again = K.build(proj, graph, seen=seen)
    assert not any(i["kind"] == "svc" for i in again), "同一批服务不该重复注入字典提示"
