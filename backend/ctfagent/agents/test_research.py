"""研究院核心纯行为回归：不启动 runtime、不访问目标、不写攻击图。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent import knowledge as K  # noqa: E402
from backend.ctfagent import methods as M  # noqa: E402
from backend.ctfagent.agents import research as R  # noqa: E402


def _versioned(detail: str) -> dict:
    return {"nodes": [{"type": "service", "key": "svc:http", "title": detail}]}


def test_tool_set_is_research_only_and_has_no_write_or_delegation_tools():
    names = set(R.RESEARCH_TOOL_NAMES)
    assert {
        "kb_search", "vuln_search", "read_file", "intel_read",
        "submit_methods", "http_request", "run_cmd", "search_intent_log",
    } <= names
    assert names.isdisjoint({
        "report_flag", "delegate", "add_node", "add_edge", "report_finding",
        "report_shell", "edit_file", "write_file", "request_hint", "payload_probe",
    })


def test_simple_first_pass_without_facts_never_triggers():
    for graph in (None, {}, {"nodes": []}, {"nodes": [{"type": "target"}]}):
        assert R.research_trigger({}, graph) == ("", "")
        assert R.research_trigger({}, graph, stall=3) == ("", "")


def test_entry_confirmed_product_and_real_kb_hit_at_stall_zero():
    # 使用仓库真实卡片检索，不把“有产品”本身伪造成命中。
    graph = _versioned(
        "Server TrustDesk/2.1；已确认网关与后端归一化不同，双重解码形状明确"
    )
    reason, sig = R.entry_research_trigger(graph, run_count=0, max_runs=2)
    assert reason.startswith("entry:") and "CD-213" in reason
    assert "playbooks/cards/CD-213-double-decode-normalization.md" in reason
    assert "|entry=1|hits=" in sig and "CD-213" in sig
    assert "trustdesk 2.1" in sig


def test_entry_requires_confirmed_graph_fact_and_never_uses_prompt(monkeypatch):
    calls = []

    def forbidden_build(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("无确认图事实时不得查库或启动研究")

    monkeypatch.setattr(K, "build", forbidden_build)
    graphs = (
        None, {}, {"nodes": []}, {"nodes": [{"type": "target", "title": "TrustDesk/2.1"}]},
        {"nodes": [{"type": "service", "title": "Server TrustDesk/2.1",
                    "tags": ["unverified"]}]},
        {"nodes": [{"type": "info", "title": "worker 猜测双重解码",
                    "verification_status": "pending"}]},
    )
    for graph in graphs:
        assert R.entry_research_trigger(graph) == ("", "")
    assert calls == []  # 题面没有进入此 API，目标节点/未验证自述也不是确认事实。


def test_entry_without_reliable_card_or_vuln_does_not_trigger(monkeypatch):
    graph = _versioned("Server TrustDesk/2.1")

    def no_kb_hit(project, retrieved_graph, *, seen, **kwargs):
        assert project == {"config": {}}  # 题面/category/配置附件不能制造命中。
        assert retrieved_graph == graph
        assert seen == set()
        return "", [
            {"kind": "svc", "title": "服务字典提示", "path": "svc:web_login"},
            {"kind": "card", "title": "缺路径，不是可靠条目", "path": ""},
        ]

    monkeypatch.setattr(K, "build", no_kb_hit)
    assert R.entry_research_trigger(graph) == ("", "")


def test_entry_multi_flag_rejects_generic_only_hits(monkeypatch):
    graph = _versioned("PHP 8.0.30 / 文件上传")
    graph["stats"] = {"flag_count": 3}
    monkeypatch.setattr(K, "build", lambda *args, **kwargs: ("", [
        {"kind": "card", "term": "文件上传 绕过", "title": "泛上传卡", "path": "playbooks/cards/CD-999-upload.md"},
    ]))
    assert R.entry_research_trigger(graph) == ("", "")


def test_entry_multi_flag_allows_exact_product_vuln(monkeypatch):
    graph = _versioned("Server TrustDesk/2.1")
    graph["stats"] = {"flag_count": 3}
    monkeypatch.setattr(K, "build", lambda *args, **kwargs: ("", [
        {"kind": "card", "term": "文件上传 绕过", "title": "泛上传卡", "path": "playbooks/cards/CD-999-upload.md"},
        {"kind": "vuln", "term": "trustdesk 2.1", "title": "CVE-2021-41773 TrustDesk", "path": "tools/cve.py"},
    ]))
    reason, _sig = R.entry_research_trigger(graph)
    assert "CVE-2021-41773" in reason
    assert "泛上传卡" not in reason


def test_entry_fullchain_card_preempts_generic_cards(monkeypatch):
    graph = _versioned("Spring WebMVC 5.3.17 / Tomcat 8080 / Spring4Shell")

    def mixed_hits(project, retrieved_graph, *, seen, **kwargs):
        return "", [
            {"kind": "card", "term": "沙箱 逃逸", "title": "CD-127 泛沙箱", "path": "playbooks/cards/CD-127-python-blacklist-jail.md"},
            {"kind": "card", "term": "fullchain apache spring redis", "title": "CD-215 Spring 专用链", "path": "playbooks/cards/CD-215-apache-spring-redis-wrapper-chain.md"},
        ]

    monkeypatch.setattr(K, "build", mixed_hits)
    reason, _sig = R.entry_research_trigger(graph)
    assert "CD-215" in reason
    assert "CD-127" not in reason


def test_entry_rejects_weak_generic_cards_even_with_paths(monkeypatch):
    graph = _versioned("Server TrustDesk/2.1；文件下载入口")

    def weak_hits(project, retrieved_graph, *, seen, **kwargs):
        return "", [
            {"kind": "card", "term": "容器 逃逸", "title": "CD-208 容器逃逸", "path": "playbooks/cards/CD-208-container-escape.md"},
            {"kind": "card", "term": "文件包含", "title": "CD-142 include sink", "path": "playbooks/cards/CD-142-include-sink-channels.md"},
            {"kind": "card", "term": "编码 绕过", "title": "泛编码卡", "path": "playbooks/cards/CD-110-permutation-dlp.md"},
        ]

    monkeypatch.setattr(K, "build", weak_hits)
    assert R.entry_research_trigger(graph) == ("", "")


def test_stall_requires_no_direction_and_returns_persistent_signature():
    reason, sig = R.research_trigger({}, {"nodes": [], "intents": []},
                                     pass_n=2, stall=2, now=1000)
    assert reason.startswith("stall:") and "stage=0" in sig and "stall=2" in sig
    # 历史 open 池可能长期残留；陈旧 open 不等于有效新方向，不能抑制 stall 研究。
    directed = {"nodes": [], "intents": [{"description": "陈旧 open", "status": "open"}]}
    stale_reason, stale_sig = R.research_trigger({}, directed, pass_n=2, stall=2, now=1000)
    assert stale_reason.startswith("stall:") and stale_sig
    # 同一停滞签名不重复；停滞加深后是可存储的新签名。
    assert R.research_trigger({}, {"nodes": []}, pass_n=2, stall=2, now=1300,
                              last_signature=sig, last_run_at=1000) == ("", "")


def test_cooldown_boundary_and_max_runs():
    kwargs = dict(pass_n=2, stall=1, cooldown_sec=240, max_runs=2)
    assert R.research_trigger({}, {"nodes": []}, now=1000,
                              last_run_at=900, **kwargs) == ("", "")
    reason, sig = R.research_trigger({}, {"nodes": []}, now=1140,
                                     last_run_at=900, **kwargs)
    assert reason and sig
    assert R.research_trigger({}, {"nodes": []}, now=2000,
                              run_count=2, **kwargs) == ("", "")
    assert R.research_trigger({}, {"nodes": []}, now=1000,
                              max_runs=0, pass_n=2, stall=1) == ("", "")


def test_confirmed_credential_and_cred_alias_trigger_but_unverified_does_not():
    for node in (
        {"type": "credential", "key": "credential:admin", "title": "admin"},
        {"type": "info", "key": "cred:admin", "title": "admin"},
    ):
        reason, sig = R.research_trigger({}, {"nodes": [node]}, now=100)
        assert reason.startswith("stage:") and "stage=2" in sig
        assert R.research_trigger({}, {"nodes": [node]}, now=500,
                                  last_signature=sig) == ("", "")
    for marker in (
        {"tags": ["unverified"]},
        {"verified": False},
        {"verification_status": "pending"},
        {"status": "hypothesis"},
    ):
        node = {"type": "credential", "key": "cred:fake", **marker}
        assert R.research_trigger({}, {"nodes": [node]}) == ("", "")
        assert R.research_trigger({}, {"nodes": [node]}, stall=2) == ("", "")


def test_new_credential_in_same_stage_changes_fact_digest_not_secret_text():
    first = {"nodes": [{"type": "credential", "key": "cred:a", "title": "secret-a"}]}
    second = {"nodes": first["nodes"] + [
        {"type": "info", "key": "cred:b", "title": "secret-b"},
    ]}
    _, sig1 = R.research_trigger({}, first)
    reason, sig2 = R.research_trigger({}, second, last_signature=sig1)
    assert reason.startswith("stage:") and sig1 != sig2
    assert "secret-a" not in sig2 and "secret-b" not in sig2


def test_foothold_shell_getshell_and_expansion_stages():
    shell_nodes = [
        {"type": "foothold", "key": "foothold:www"},
        {"type": "info", "key": "goal:shell:www", "tags": ["getshell"]},
        {"type": "goal", "key": "goal:shell:www", "tags": ["shell"]},
    ]
    for node in shell_nodes:
        reason, sig = R.research_trigger({}, {"nodes": [node]})
        assert reason.startswith("stage:") and "stage=3" in sig
    priv = {"nodes": [{"type": "foothold", "key": "foothold:www",
                       "tags": ["privesc", "root"]}]}
    reason, sig = R.research_trigger({}, priv)
    assert reason.startswith("stage:") and "stage=4" in sig
    lateral = {"nodes": [], "edges": [{"relation": "PIVOTS_TO", "from": "a", "to": "b"}]}
    reason, sig = R.research_trigger({}, lateral)
    assert reason.startswith("stage:") and "stage=4" in sig


def test_version_signature_only_triggers_from_second_pass():
    old = _versioned("Server: TrustDesk/1.2.3")
    new = _versioned("Server: TrustDesk/1.2.4")
    assert R.research_trigger({}, old, pass_n=1) == ("", "")
    reason, sig = R.research_trigger({}, old, pass_n=2, now=100)
    assert reason.startswith("product:")
    assert "stage=1" in sig and "trustdesk 1.2.3" in sig
    assert R.research_trigger({}, old, pass_n=2, last_signature=sig) == ("", "")
    reason2, sig2 = R.research_trigger({}, new, pass_n=2, last_signature=sig)
    assert reason2.startswith("product:") and "trustdesk 1.2.4" in sig2


def test_brief_has_stage_focus_dedup_negatives_and_safe_method_submission():
    graph = {
        "nodes": [{"type": "service", "title": "Server TrustDesk/1.2.3"}],
        "disproved": [{"description": "老密码 spraying", "failure_fingerprint": "401"}],
        "negatives": ["目录词表无命中"],
    }
    cards = [
        {"title": "TrustDesk 读文件", "applies": "Server 确为 1.2.3"},
        {"title": " trustdesk 读文件 ", "applies": "重复卡"},
    ]
    text = R.research_brief({}, graph, cards, "product: 版本变化")
    assert "当前阶段：1" in text and "下一步研究重点" in text
    assert "trustdesk 1.2.3" in text
    assert text.count("TrustDesk 读文件") == 1
    assert "negatives/disproved" in text and "401" in text and "目录词表" in text
    assert "只读无害核对" in text and "submit_methods" in text and "applies" in text
    assert "verified=true" in text


def test_brief_recognizes_problem_and_only_confirmed_facts():
    project = {
        "target": "http://10.0.0.5:8080",
        "config": {
            "description": "TrustDesk 下载中心，分析文件读取链",
            "attachments": ["source/app.py", "schema.sql"],
        },
    }
    graph = {"nodes": [
        {"type": "service", "key": "svc:web", "title": "TrustDesk/1.2.3",
         "detail": "Server TrustDesk/1.2.3；download 参数已确认"},
        {"type": "credential", "key": "cred:fake", "title": "UNVERIFIED-SELF-ASSERTION",
         "detail": "password=do-not-show", "tags": ["unverified"]},
        {"type": "credential", "key": "cred:real", "title": "已确认账号",
         "detail": {"username": "admin", "password": "do-not-show"}},
    ]}
    text = R.research_brief(project, graph, [], "stall: 无有效新方向")
    assert "TrustDesk 下载中心" in text and "source/app.py" in text
    assert "http://10.0.0.5:8080" in text
    assert "download 参数已确认" in text
    assert "UNVERIFIED-SELF-ASSERTION" not in text and "do-not-show" not in text
    assert "read_file / intel_read" in text
    assert len(text) <= 4800


def test_execution_role_by_category_and_stage():
    assert R.execution_role({"config": {"ctf_category": "reverse"}}, {}) == "reverse"
    assert R.execution_role({"config": {"ctf_category": "re"}}, {}) == "reverse"
    for cat in ("pwn", "crypto", "forensics"):
        assert R.execution_role({"config": {"ctf_category": cat}}, {}) == "protocol-model"
    assert R.execution_role({"config": {"ctf_category": "web"}}, {}) == "web-exploit"
    shell = {"nodes": [{"type": "foothold", "key": "foothold:a"}]}
    assert R.execution_role({}, shell) == "flag-hunt"
    root = {"nodes": [{"type": "foothold", "key": "foothold:a", "tags": ["root"]}]}
    assert R.execution_role({}, root) == "lateral"
    assert R.execution_role({}, {}) not in {"research", "lead"}


def test_execution_task_verified_first_full_cards_facts_and_limit():
    cards = [
        {"title": "未核对卡", "verified": False, "applies": "先确认版本",
         "steps": ["curl -s http://t/unverified"]},
        {"title": "已核对完整卡", "verified": True, "applies": "TrustDesk/1.2.3 且 download 存在",
         "steps": [f"curl -s http://t/download?step={i}" for i in range(6)],
         "poc": "playbooks/cards/example.md", "quote": "HTTP/1.1 200 OK",
         "source": "vuln"},
    ]
    text = R.execution_task(cards, "stage: foothold")
    assert text.index("### 已核对完整卡") < text.index("### 未核对卡")
    assert "先 verified" in text and "执行后写事实" in text
    assert "TrustDesk/1.2.3" in text and "step=5" in text
    assert "playbooks/cards/example.md" in text and "HTTP/1.1 200 OK" in text
    assert len(text) <= 6000
    long_cards = [{"title": f"卡 {i}", "verified": True,
                   "steps": [f"curl -s http://t/{i}/{j}/" + "x" * 240 for j in range(6)]}
                  for i in range(12)]
    assert len(R.execution_task(long_cards, "limit")) <= 6000


def test_applies_validate_add_render_and_legacy_cards(tmp_path):
    ws = str(tmp_path / "ws")
    applies = "  Server 明确为 TrustDesk/1.2.3  " + "x" * 500
    result = M.add(ws, [{
        "title": "TrustDesk 下载口读文件",
        "steps": ["curl -s 'http://t/download?f=etc/passwd'"],
        "applies": applies,
    }])
    card = result["accepted"][0]
    assert card["applies"].startswith("Server 明确")
    assert len(card["applies"]) == M.MAX_APPLIES
    stored = M.load(ws)[0]
    assert stored["applies"] == card["applies"]
    rendered = M.render(ws, max_chars=2000)
    assert "依据/前提" in rendered and "Server 明确" in rendered

    legacy = [{"title": "旧版方法卡", "steps": ["curl -s http://t/old"], "verified": False}]
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "methods.json").write_text(json.dumps(legacy), encoding="utf-8")
    old = M.validate(M.load(str(tmp_path / "legacy")))[0][0]
    assert old["applies"] == ""
    assert "旧版方法卡" in M.render(str(tmp_path / "legacy"))


def test_verified_still_fails_closed_with_applies(tmp_path):
    result = M.add(str(tmp_path / "ws"), [{
        "title": "伪造已核对", "steps": ["curl -s http://t/"],
        "applies": "即使前提写全也不能绕过证据闸",
        "verified": True, "quote": "HTTP/1.1 200 OK",
    }], quote_blob="")
    # 2026-12-24（T-Vuls F12）：证据闸关着 → verified 强制降级，但卡片照收（不整条退回）。
    assert len(result["accepted"]) == 1
    assert result["accepted"][0]["verified"] is False
    assert "无法确认核对过程" in result["accepted"][0]["downgraded"]


def test_product_versions_are_observed_deduped_filtered_and_capped():
    graph = {"nodes": [
        {"title": "10.0.0.5:8080 TrustDesk/2.1", "detail": "Server TrustDesk/2.1 Python/3.14"},
        {"title": "10.0.0.5:80 nginx/1.24.0", "detail": "Server: nginx/1.24.0"},
        {"title": "duplicate", "detail": "server=trustdesk/2.1"},
        {"title": "one", "detail": "Server Acme/1.2.3"},
        {"title": "two", "detail": "Server Beta/4.5.6"},
        {"title": "three", "detail": "Server Gamma/7.8.9"},
        {"title": "four", "detail": "Server Delta/10.11.12"},
    ]}
    got = K.product_versions_of(graph)
    assert got[0] == "trustdesk 2.1"
    assert got.count("trustdesk 2.1") == 1
    assert len(got) == 4
    assert not any(x.startswith(("nginx ", "python ", "http ")) for x in got)
    assert "8080" not in got and "10.0.0.5" not in got
    # 老接口保持原来的“仅产品名”语义。
    assert "trustdesk" in K.products_of(graph)
    assert all(" " not in p for p in K.products_of(graph))
    assert K.product_versions_of({"nodes": [{"title": "10.0.0.5:8080 plain endpoint"}]}) == []


def test_build_prefers_versioned_vuln_queries_and_keeps_unversioned_fallback(monkeypatch):
    calls = []

    def fake_pick(products, **kwargs):
        calls.append(list(products))
        return []

    monkeypatch.setattr(K, "pick_vulns", fake_pick)
    K.build({"config": {}}, _versioned("Server TrustDesk/1.2.3"), seen=set())
    assert calls[-1][0] == "trustdesk 1.2.3"
    K.build({"config": {}}, {"nodes": [{"title": "x", "detail": "Server TrustDesk"}]}, seen=set())
    assert calls[-1] == ["trustdesk"]


def test_pick_vulns_passes_exact_versioned_query(monkeypatch):
    queries = []

    def fake_search(*, query, topn):
        queries.append(query)
        return [{"path": "tools/cve.py", "name": "TrustDesk issue", "cves": ["CVE-TEST"]}]

    import backend.ctfagent.vuln as V
    monkeypatch.setattr(V, "search", fake_search)
    monkeypatch.setattr(K, "excerpt", lambda *args, **kwargs: "harmless")
    got = K.pick_vulns(["trustdesk 1.2.3"], limit=1)
    assert queries == ["trustdesk 1.2.3"]
    assert got[0]["term"] == "trustdesk 1.2.3"


def test_double_decode_normalization_card_is_discoverable():
    _, items = K.build(
        {"config": {"description": "网关与后端归一化不同，需编码点段与二次解码组合"}},
        None,
        seen=set(),
    )
    assert items, items
    assert any("CD-213" in i["path"] for i in items), items


def test_research_brief_includes_workspace_evidence_handles(tmp_path, monkeypatch):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "workspaces_dir", str(tmp_path), raising=False)
    root = tmp_path / "p-evidence"
    (root / "raw").mkdir(parents=True)
    (root / "raw" / "probe.txt").write_text("verified output", encoding="utf-8")
    (root / "BRIEF.md").write_text("confirmed service", encoding="utf-8")
    project = {"id": "p-evidence", "target": "http://target", "config": {"description": "download"}}
    text = R.research_brief(project, {"nodes": []}, [], "stall")
    assert "直接证据" in text
    assert "raw/probe.txt" in text
    assert "BRIEF.md" in text
    assert "队友已验证输出" in text


def test_research_role_spec_exists_but_not_default_fanout():
    from backend.ctfagent.agents import prompts as P

    agents = P.build_subagents("flag", raw_capability=True)
    spec = agents["research"]
    prompt = spec["prompt"]
    assert spec["description"]
    assert P._WORKER_CAP_BLOCK_MARKER in prompt
    assert "submit_methods" in prompt and "只读" in prompt and "无害" in prompt
    assert "GET/HEAD" in prompt and "payload_probe" not in prompt
    assert "report_flag" in prompt and "delegate" in prompt  # 明确禁令
    assert "research" not in P.default_fanout_roles("flag")
    assert "research" not in P.binary_fanout_roles("flag")
