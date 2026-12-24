"""Multi-host value triage and scheduler/session wiring regressions."""
from __future__ import annotations

import asyncio
from copy import deepcopy
from types import SimpleNamespace

from .graph.intentsched import rank_intents
from .host_triage import host_triage_brief, triage_hosts

NOW = 1_800_000_000.0


def target(host: str) -> dict:
    return {"key": f"target:{host}", "type": "target", "title": host, "host": host}


def product(host: str, name: str, version: str = "", detail: str = "") -> dict:
    return {
        "key": f"svc:http@{host}", "type": "service", "host": host,
        "title": f"{name}{('/' + version) if version else ''}",
        "product": name, "version": version, "detail": detail,
        "tags": [f"host:{host}"],
    }


def vuln(host: str, name: str = "SQL injection confirmed") -> dict:
    return {
        "key": f"vuln:sqli@{host}", "type": "vuln", "host": host,
        "title": name, "detail": "repeatable boolean response difference",
        "tags": ["verified", f"host:{host}"],
    }


def graph_two(left_product: dict, right_product: dict) -> dict:
    return {"nodes": [
        target("10.0.0.10"), target("10.0.0.20"), left_product, right_product,
    ], "edges": [], "findings": []}


def fantastic_gitea_graph() -> dict:
    return graph_two(
        product("10.0.0.10", "FantasticBlog", "1.0", "CVE-2022-28512 candidate shape"),
        product("10.0.0.20", "Gitea", "1.21"),
    )


def intent(iid: str, description: str, host: str, *, blocked: bool = False) -> dict:
    return {
        "id": iid, "description": description, "rationale": "", "status": "open",
        "host": host, "from_keys": [f"svc:http@{host}"], "strategy_key": f"svc:http@{host}::test",
        "updated_at": NOW, "attempt_count": 0, "_blocked": blocked,
    }


def by_host(graph: dict) -> dict[str, dict]:
    return {row["host"]: row for row in triage_hosts(graph)}


def test_mip_product_and_cve_shape_beat_ordinary_gitea_without_vuln_claim():
    rows = by_host(fantastic_gitea_graph())
    assert rows["10.0.0.10"]["score"] > rows["10.0.0.20"]["score"]
    assert rows["10.0.0.10"]["vulns"] == 0, "CVE/product shape is not vulnerability proof"
    assert "FantasticBlog" in rows["10.0.0.10"]["reason"]
    assert "CVE-2022-28512" in rows["10.0.0.10"]["reason"]
    assert "非永久排除" in rows["10.0.0.20"]["reason"]


def test_fantasticblog_sqli_ranks_before_gitea_directory_enumeration():
    graph = fantastic_gitea_graph()
    gitea = intent("gitea-scan", "Gitea 目录枚举并跑大字典", "10.0.0.20")
    fantastic = intent("fantastic-sqli", "验证 FantasticBlog order 参数 SQL 注入", "10.0.0.10")
    ranked = rank_intents([gitea, fantastic], all_intents=[gitea, fantastic], now=NOW, graph=graph)
    assert [row["id"] for row in ranked] == ["fantastic-sqli", "gitea-scan"]
    assert ranked[0]["_score"] > ranked[1]["_score"]
    assert ranked[0]["_host_value_bias"] > 0
    assert ranked[1]["_host_value_bias"] < 0
    assert "主机价值" in ranked[0]["_why"]


def test_wordpress_is_not_permanently_blacklisted_and_confirmed_vuln_promotes_it():
    graph = graph_two(
        product("10.0.0.10", "FantasticBlog"),
        product("10.0.0.20", "WordPress", "6.0"),
    )
    before = by_host(graph)
    wp = intent("wp", "WordPress 定向漏洞复核", "10.0.0.20")
    ranked = rank_intents([wp], now=NOW, graph=graph)
    assert len(ranked) == 1 and not ranked[0]["_blocked"]
    assert ranked[0]["_host_value_bias"] < 0, "small prior, not removal or permanent block"

    confirmed = deepcopy(graph)
    confirmed["nodes"].append(vuln("10.0.0.20"))
    after = by_host(confirmed)
    assert after["10.0.0.20"]["score"] > before["10.0.0.20"]["score"]
    assert after["10.0.0.20"]["score"] > after["10.0.0.10"]["score"]
    promoted = rank_intents([wp], now=NOW, graph=confirmed)[0]
    assert promoted["_host_value_bias"] > 0
    assert "已确认漏洞" in after["10.0.0.20"]["reason"]


def test_only_real_vuln_evidence_promotes_low_value_host_not_candidate_or_rejected():
    graph = graph_two(product("10.0.0.10", "UnknownAppliance"), product("10.0.0.20", "WordPress"))
    baseline = by_host(graph)["10.0.0.20"]["score"]
    candidate = vuln("10.0.0.20", "candidate SQLi")
    candidate.update({"status": "candidate", "tags": ["candidate"]})
    graph["nodes"].append(candidate)
    assert by_host(graph)["10.0.0.20"]["score"] == baseline
    assert by_host(graph)["10.0.0.20"]["vulns"] == 0
    graph["nodes"][-1] = vuln("10.0.0.20")
    assert by_host(graph)["10.0.0.20"]["vulns"] == 1


def test_foothold_is_stronger_than_product_prior():
    graph = graph_two(product("10.0.0.10", "FantasticBlog"), product("10.0.0.20", "WordPress"))
    graph["nodes"].append({
        "key": "foothold:shell@10.0.0.20", "type": "foothold", "host": "10.0.0.20",
        "title": "confirmed shell", "is_rce": True, "tags": ["getshell"],
    })
    rows = by_host(graph)
    row = rows["10.0.0.20"]
    assert row["footholds"] == 1
    assert row["score"] > rows["10.0.0.10"]["score"]
    assert "已确认foothold" in row["reason"]


def test_unknown_is_neutral_and_all_mip_extensions_are_recognised():
    unknown = by_host({"nodes": [target("10.0.0.30")]})["10.0.0.30"]
    assert unknown["score"] == 50 and "中性" in unknown["reason"]
    for name in ("Jenkins", "Redis", "Notes", "Quiz", "ED01", "PgAdmin", "Nexus", "Pluck", "Cacti", "Spring"):
        row = by_host({"nodes": [target("10.0.0.30"), product("10.0.0.30", name)]})["10.0.0.30"]
        assert row["score"] > unknown["score"], (name, row)
        assert "MIP" in row["reason"], (name, row)


def test_apache_is_not_globally_high_but_2449_is_a_known_target_version():
    normal = by_host({"nodes": [target("10.0.0.30"), product("10.0.0.30", "Apache", "2.4.58")]})["10.0.0.30"]
    target_row = by_host({"nodes": [target("10.0.0.30"), product("10.0.0.30", "Apache", "2.4.49")]})["10.0.0.30"]
    assert normal["score"] < 50
    assert target_row["score"] >= 74
    assert "CVE-2021-41773" in target_row["reason"]


def test_brief_only_for_multiple_hosts_bounded_and_explicit_about_cost():
    single = {"nodes": [target("10.0.0.10"), product("10.0.0.10", "FantasticBlog")]}
    assert host_triage_brief({"nodes": []}) == ""
    assert host_triage_brief(single) == ""
    brief = host_triage_brief(fantastic_gitea_graph())
    assert brief and "先验证高价值主机" in brief
    assert "不跑大字典" in brief and "不永久拉黑" in brief
    assert "10.0.0.10" in brief and "10.0.0.20" in brief
    assert len(host_triage_brief(fantastic_gitea_graph(), max_chars=300)) <= 300


def test_pure_triage_and_stable_intent_order_and_blocked_last():
    graph = fantastic_gitea_graph()
    snapshot = deepcopy(graph)
    assert triage_hosts(graph) == triage_hosts(graph)
    assert graph == snapshot

    first = {"id": "first", "description": "same low-cost check", "from_keys": ["info:x"], "updated_at": NOW}
    second = {"id": "second", "description": "same low-cost check", "from_keys": ["info:y"], "updated_at": NOW}
    blocked = intent("blocked", "FantasticBlog SQL 注入", "10.0.0.10", blocked=True)
    out = rank_intents([first, second, blocked], now=NOW, graph=graph)
    assert [row["id"] for row in out][:2] == ["first", "second"]
    assert out[-1]["id"] == "blocked", "host bias must not override dependency blocking"


def test_refresh_focus_graph_resets_single_host_and_injects_only_dynamic_user(monkeypatch, tmp_path):
    from .agents import prompts
    from .agents.session import ProjectAgent
    from .graph import store as gstore

    current = {"graph": fantastic_gitea_graph()}

    async def fake_get_graph(_project_id):
        return deepcopy(current["graph"])

    monkeypatch.setattr(gstore, "get_graph", fake_get_graph)
    monkeypatch.setattr(prompts, "worker_capability_block", lambda *args, **kwargs: "")
    agent = ProjectAgent.__new__(ProjectAgent)
    agent.project_id = "p-host-triage"
    agent.project = {"id": "p-host-triage", "config": {}}
    agent.workspace_dir = str(tmp_path)
    agent.ctx = SimpleNamespace(run_id="run-test")
    agent._roles = {}
    agent._chain_brief = ""

    asyncio.run(agent._refresh_focus_graph())
    assert agent._host_triage_brief
    lead_user = agent._focused_instruction("lead", "original instruction")
    assert "【多主机价值排序 · 仅此 user 消息有效】" in lead_user
    assert "先验证高价值主机" in lead_user

    current["graph"] = {"nodes": [target("10.0.0.10"), product("10.0.0.10", "FantasticBlog")]}
    asyncio.run(agent._refresh_focus_graph())
    assert agent._host_triage_brief == ""
    simple_user = agent._focused_instruction("lead", "original instruction")
    assert "多主机价值排序" not in simple_user
