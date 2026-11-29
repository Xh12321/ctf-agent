"""P42 回归：内网测绘（fscan/nmap）+ 传输通道 + 内网卡片（2026-11-28）。

## 背景（托管那轮 TSecBench 实测）

| 题 | 结果 | 根因 |
|---|---|---|
| com-1-005 三层内网-嵌套 SSRF | 4 次尝试，**0 flag** | 没有"通道"概念：本机直连到不了第二层 |
| com-1-008 IPTV运维网络渗透 | 拿到 1 flag 后空转 42 分钟 | 镜像里连 `ssh`/`snmpwalk`/`nbtscan` 都没有，也没有批量测绘 |

本文件锁死四件事：

1. fscan 输出能被解析成结构化记录（且同 host:port 不重复计数）；
2. 只回差异（已知 host:port 不再上报）；
3. 通道可登记 / 可拼 URL / 能嵌套（`{P}` 编码 vs raw）；
4. 三个新工具注册进 `/agent-tools`，内网卡片能被开题路由索引到。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.graph.channels import (  # noqa: E402
    build_channel_url,
    channel_summary,
    channels_from_graph,
    normalize_channel,
    pick_channel,
)
from tools.recon.lanrecon import (  # noqa: E402
    compact,
    parse_fscan,
    parse_nmap_xml,
)

FSCAN_OUT = """10.0.177.5:22 open
[*] 10.0.177.5 SSH 10.0.177.5:22
10.0.177.5:445 open
[+] 10.0.177.5:445 MS17-010
[+] 10.0.177.5:3306 mysql root 123456
[+] WebTitle: http://10.0.177.5:80 code:200 len:1234 title:IPTV 运维平台
[+] 10.0.177.5:6379 Redis 未授权
"""


def test_parse_fscan_structured_and_dedup():
    r = parse_fscan(FSCAN_OUT)
    svc = {(s["host"], s["port"]): s for s in r["services"]}
    assert ("10.0.177.5", "22") in svc
    assert svc[("10.0.177.5", "22")]["service"] == "SSH"
    assert len(r["services"]) == 2, f"同 host:port 重复计数了：{r['services']}"
    assert r["creds"] and r["creds"][0]["user"] == "root"
    assert r["creds"][0]["password"] == "123456"
    assert r["vulns"] and r["vulns"][0]["kind"].upper().startswith("MS17")
    assert r["web"] and r["web"][0]["title"].startswith("IPTV")


def test_compact_only_returns_new():
    r = parse_fscan(FSCAN_OUT)
    out = compact(r, known={("10.0.177.5", "22")})
    ports = {(s["host"], s["port"]) for s in out["new_services"]}
    assert ("10.0.177.5", "22") not in ports
    assert ("10.0.177.5", "445") in ports
    assert out["creds"], "差异视图不该丢掉弱口令"
    assert out["new_count"] == len(out["new_services"])


def test_parse_nmap_xml():
    xml = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.177.9" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="6379"><state state="open"/>
<service name="redis" product="Redis" version="6.2"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/></port></ports>
</host></nmaprun>"""
    r = parse_nmap_xml(xml)
    assert r["alive"] == ["10.0.177.9"]
    assert len(r["services"]) == 1
    assert r["services"][0]["port"] == "6379"
    assert "Redis" in r["services"][0]["banner"]


# ---------------------------------------------------------------- 通道

def test_normalize_channel_requires_template():
    assert normalize_channel({"protocols": ["http"]}) is None
    ch = normalize_channel({"template": "http://h/fetch?url={P}",
                            "protocols": ["http", "gopher"], "echo": False})
    assert ch and ch["protocols"] == ["http", "gopher"] and ch["echo"] is False


def test_build_channel_url_encodes_by_default():
    ch = {"template": "http://entry/fetch?url={P}"}
    url = build_channel_url(ch, "http://10.0.0.9/a?b=1")
    # quote(safe="") 不编码 IP 数字，但会把 :// 和 ? = 编掉 —— 内层地址不能以裸 URL 形式出现在外层参数里
    assert "http://10.0.0.9" not in url, "默认必须 URL 编码"
    assert "%3A%2F%2F10.0.0.9" in url or "%3a%2f%2f10.0.0.9" in url
    raw = build_channel_url(ch, "http://10.0.0.9/a?b=1", raw=True)
    assert "http://10.0.0.9/a?b=1" in raw


def test_channels_from_graph_explicit_and_guessed():
    graph = {"nodes": [
        {"id": "n1", "key": "vuln:ssrf@10.0.177.1", "type": "vuln",
         "title": "fetch 参数 SSRF", "detail": {"channel": {
             "template": "http://10.0.177.1:8080/fetch?url={P}", "protocols": ["http"]}}},
        {"id": "n2", "key": "vuln:proxy", "type": "vuln", "title": "开放代理",
         "detail": {"evidence": "GET http://10.0.177.1:8080/proxy?target=http://a/b 200"}},
        {"id": "n3", "key": "info:nginx", "type": "info", "title": "nginx", "detail": {}},
    ]}
    chans = channels_from_graph(graph)
    assert len(chans) == 2, [c["id"] for c in chans]
    assert chans[0]["id"] == "n1" and chans[0]["registered"] is True
    assert chans[1]["registered"] is False
    assert "{P}" in chans[1]["template"]
    assert "开放代理" in channel_summary(chans)


def test_pick_channel_by_id_or_title():
    chans = [{"id": "n1", "node_key": "k1", "title": "SSRF-A", "template": "http://a/?u={P}"},
             {"id": "n2", "node_key": "k2", "title": "SSRF-B", "template": "http://b/?u={P}"}]
    assert pick_channel(chans, "n2")["id"] == "n2"
    assert pick_channel(chans, "SSRF-A")["id"] == "n1"
    assert pick_channel(chans, "不存在") is None


def test_nested_channel_chain_works():
    """嵌套：第一跳产出第二跳的 URL，第二跳再当模板。"""
    outer = {"template": "http://entry/fetch?url={P}"}
    inner_target = "http://10.0.0.20/inner?next=http://10.0.0.30/admin"
    hop1 = build_channel_url(outer, inner_target)
    assert hop1.startswith("http://entry/fetch?url=")
    inner = {"template": "http://10.0.0.20/inner?next={P}"}
    hop2 = build_channel_url(inner, "http://10.0.0.30/admin")
    assert "10.0.0.30" in hop2


# ---------------------------------------------------------------- 接线

def test_new_tools_registered():
    tools_src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    for name in ("fscan_run", "lan_sweep", "channel_request"):
        assert f'"{name}"' in tools_src, f"{name} 没注册"
        assert name in tools_src[tools_src.index("tools = ["):], f"{name} 不在 tools 列表"
    store_src = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    assert "async def set_node_channel" in store_src
    prompts_src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "_internal_net_tools_block" in prompts_src


def test_internal_cards_indexed():
    sys.path.insert(0, str(REPO / "tools"))
    import route  # type: ignore

    idx = route.build_index()
    names = {r["src"] for r in idx}
    for card in ("卡片 CD-200-chain-ssrf", "卡片 CD-201-ops-service-enum", "卡片 CD-202-ad-lateral"):
        assert card in names, f"{card} 没被开题路由索引到（检查触发条件段落格式）"
    # 卡片必须能命中"内网/SSRF"这类观测
    hits = route.match("内网 三层 SSRF 嵌套", idx, topn=6)
    assert hits, "内网观测没匹配到任何卡片"
