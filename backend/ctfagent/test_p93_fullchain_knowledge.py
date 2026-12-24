"""FullChain 五卡的精确发现、隔离与 research entry 回归。"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import knowledge as K  # noqa: E402
from backend.ctfagent.agents import research as R  # noqa: E402


CASES = (
    (
        "fullchain fantasticblog dawa joomla",
        "CD-214-fantasticblog-dawa-joomla-chain.md",
        "FantasticBlog Dawa Joomla API CVE-2022-28512 CVE-2022-30887 CVE-2023-23752",
        "SQLi schema credential then fixed-target HTTP relay",
    ),
    (
        "fullchain apache spring redis",
        "CD-215-apache-spring-redis-wrapper-chain.md",
        "CVE-2021-41773 Spring4Shell Node-Redis CVE-2022-22965 CVE-2022-0543",
        "Apache RCE to Spring4Shell to Node-Redis HTTP wrapper",
    ),
    (
        "fullchain ed01 pgadmin nexus",
        "CD-216-ed01-pgadmin-nexus-chain.md",
        "ED01 PgAdmin Nexus Repository CVE-2022-28524 CVE-2023-5002 CVE-2024-4956",
        "PgAdmin backend RCE with CSRF then Nexus preserve path",
    ),
    (
        "fullchain quiz pluck jenkins",
        "CD-217-quiz-pluck-jenkins-chain.md",
        "Web Based Quiz Pluck Jenkins CLI CVE-2022-32991 CVE-2023-50564 CVE-2024-23897",
        "Pluck module upload then forwarding to Jenkins CLI",
    ),
    (
        "fullchain notes cacti spring",
        "CD-218-notes-cacti-spring-chain.md",
        "Notes CMS Cacti Spring Cloud Function CVE-2023-7130 CVE-2023-39361 CVE-2022-22963",
        "DB DNS integrity then Cacti and SpEL no stdout",
    ),
)


def _card_path(filename: str) -> str:
    return "playbooks/cards/" + filename


@pytest.mark.parametrize("term,filename,description,shape", CASES)
def test_fullchain_cards_are_discoverable_by_product_cve_and_shape(
    term, filename, description, shape
):
    assert term in K.CARD_RULES
    assert term in K.techs_of(description)
    assert term in K.techs_of(shape)
    _, items = K.build(
        {"config": {"description": description}},
        None,
        seen=set(),
        limit_cards=1,
        limit_vuln=0,
    )
    assert [i["path"] for i in items] == [_card_path(filename)]
    direct = K.pick_cards([term], limit=1)
    assert direct[0]["path"] == _card_path(filename)
    assert (REPO / direct[0]["path"]).is_file()


def test_fullchain_cards_have_operational_sections_and_no_answers():
    for _, filename, _, _ in CASES:
        text = (REPO / _card_path(filename)).read_text(encoding="utf-8")
        for section in ("applies", "steps", "verification", "blockers", "禁止无效路线"):
            assert section in text, (filename, section)
        assert not re.search(r"flag\s*\{", text, re.I), filename
        assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text), filename
        assert not re.search(r"(?i)\b(?:password|passwd|token)\s*[:=]\s*\S+", text), filename


@pytest.mark.parametrize("description", (
    "在线 JavaScript vm2 沙箱，检查隔离执行上下文",
    "Apache HTTP Server with Spring MVC and Jenkins GitLab CI",
    "ordinary notes and quiz user interface",
))
def test_fullchain_keywords_do_not_pollute_js_or_unrelated_questions(description):
    _, items = K.build(
        {"config": {"description": description}},
        None,
        seen=set(),
        limit_cards=6,
        limit_vuln=0,
    )
    paths = {i["path"] for i in items if i["kind"] == "card"}
    assert paths.isdisjoint({_card_path(case[1]) for case in CASES})


@pytest.mark.parametrize("term,filename,description,shape", CASES)
def test_entry_allows_confirmed_fullchain_fact_and_dedicated_card(
    term, filename, description, shape
):
    graph = {"nodes": [{
        "type": "vuln",
        "key": "confirmed:" + term,
        "title": description,
        "verified": True,
    }]}
    reason, signature = R.entry_research_trigger(graph, run_count=0, max_runs=2)
    assert reason.startswith("entry:")
    assert filename in reason
    assert "|entry=1|hits=" in signature and filename in signature


def test_entry_allows_high_relevance_lateral_term():
    graph = {"nodes": [{
        "type": "info",
        "title": "已确认内网横向通道",
        "detail": "跳板到已确认下一跳的 HTTP 连接已验证",
        "verified": True,
    }]}
    reason, signature = R.entry_research_trigger(graph)
    assert reason.startswith("entry:")
    assert "|entry=1|hits=" in signature


@pytest.mark.parametrize("graph", (
    {"nodes": [{"type": "service", "title": "host:22", "detail": "OpenSSH"}]},
    {"nodes": [{"type": "service", "title": "host:80", "detail": "static welcome"}]},
    {"nodes": [{"type": "info", "title": "普通静态页面", "verified": True}]},
    {"nodes": [{
        "type": "vuln", "title": "Cacti CVE-2023-39361", "tags": ["unverified"],
    }]},
))
def test_entry_rejects_generic_service_unrelated_or_unconfirmed_facts(graph):
    assert R.entry_research_trigger(graph) == ("", "")
