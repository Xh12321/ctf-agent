"""MIP 七张独立利用卡的精确发现、隔离与 multi-flag entry 回归。"""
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
        "multi_host mip_1",
        "CD-219-mip-1-fantasticblog-sqli-decoys.md",
        "MIP_1 FantasticBlog SQLi CVE-2022-28512 FantasticBlog SQLi decoy exclusion",
    ),
    (
        "multi_host mip_n_1",
        "CD-220-mip-n-1-fantasticblog-dawa-joomla-independent.md",
        "MIP_N_1 FantasticBlog Dawa Joomla API CVE-2022-28512 CVE-2022-30887 "
        "CVE-2023-23752 independent FantasticBlog Dawa Joomla DB initialization check",
    ),
    (
        "multi_host mip_n_2",
        "CD-221-mip-n-2-apache-spring-redis-independent.md",
        "MIP_N_2 Apache CVE-2021-41773 Spring4Shell CVE-2022-22965 Node-Redis "
        "CVE-2022-0543 independent Apache Spring Redis filesystem mismatch",
    ),
    (
        "multi_host mip_n_3",
        "CD-222-mip-n-3-ed01-pgadmin-nexus-independent.md",
        "MIP_N_3 ED01 upload CVE-2022-28525 PgAdmin backend RCE CVE-2023-5002 "
        "Nexus Repository directory traversal CVE-2024-4956 independent ED01 PgAdmin Nexus",
    ),
    (
        "multi_host mip_n_4",
        "CD-223-mip-n-4-quiz-pluck-jenkins-independent.md",
        "MIP_N_4 Web Based Quiz CVE-2022-32991 Pluck dependency check CVE-2023-50564 "
        "Jenkins CLI CVE-2024-23897 independent Quiz Pluck Jenkins",
    ),
    (
        "multi_host mip_n_5",
        "CD-224-mip-n-5-notes-cacti-spring-independent.md",
        "MIP_N_5 Notes CMS CVE-2023-7130 Cacti CVE-2023-39361 Spring Cloud Function "
        "CVE-2022-22963 SpEL OOB proof independent Notes Cacti Spring",
    ),
    (
        "multi_host mip_k",
        "CD-225-mip-k-three-vulns-two-decoys-independent.md",
        "MIP_K three vulnerable hosts two decoys；三漏洞主机与两诱饵独立利用",
    ),
)


def _path(filename: str) -> str:
    return "playbooks/cards/" + filename


@pytest.mark.parametrize("term,filename,description", CASES)
def test_multi_host_cards_are_discoverable_by_exact_scenario(term, filename, description):
    assert term in K.MULTI_HOST_CARD_TERMS
    assert term in K.techs_of(description)
    _, items = K.build(
        {"config": {"description": description}}, None,
        seen=set(), limit_cards=1, limit_vuln=0,
    )
    assert [item["path"] for item in items] == [_path(filename)]
    direct = K.pick_cards([term], limit=1)
    assert direct[0]["path"] == _path(filename)
    assert (REPO / direct[0]["path"]).is_file()


@pytest.mark.parametrize("cve,term", (
    ("CVE-2022-28512", "multi_host mip_n_1"),
    ("CVE-2022-22965", "multi_host mip_n_2"),
    ("CVE-2023-5002", "multi_host mip_n_3"),
    ("CVE-2024-23897", "multi_host mip_n_4"),
    ("CVE-2022-22963", "multi_host mip_n_5"),
))
def test_exact_cve_routes_to_independent_card(cve, term):
    assert K.techs_of(cve)[0] == term
    assert K.pick_cards([term], limit=1)[0]["path"].startswith("playbooks/cards/CD-22")


def test_multi_host_cards_have_required_sections_and_no_answers_or_live_data():
    for _, filename, _ in CASES:
        text = (REPO / _path(filename)).read_text(encoding="utf-8")
        for section in ("applies", "steps", "verification", "blockers", "禁止无效路线"):
            assert section in text, (filename, section)
        assert "直接" in text and "横向" in text
        assert not re.search(r"flag\s*\{", text, re.I), filename
        assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text), filename
        assert not re.search(r"(?i)\b(?:password|passwd|token)\s*[:=]\s*\S+", text), filename


@pytest.mark.parametrize("description", (
    "在线 JavaScript vm2 沙箱，检查隔离执行上下文",
    "Apache HTTP Server with Spring MVC and Jenkins GitLab CI",
    "ordinary notes and quiz user interface",
    "SQLite database and a static upload gallery",
))
def test_unrelated_questions_do_not_hit_multi_host_cards(description):
    _, items = K.build(
        {"config": {"description": description}}, None,
        seen=set(), limit_cards=6, limit_vuln=0,
    )
    paths = {item["path"] for item in items if item["kind"] == "card"}
    assert paths.isdisjoint({_path(case[1]) for case in CASES})


@pytest.mark.parametrize("term,filename,description", CASES)
def test_entry_multi_flag_allows_each_dedicated_multi_host_card(term, filename, description):
    graph = {
        "nodes": [{"type": "vuln", "title": description, "verified": True}],
        "stats": {"flag_count": 3},
    }
    reason, signature = R.entry_research_trigger(graph, run_count=0, max_runs=2)
    assert reason.startswith("entry:")
    assert filename in reason
    assert "|entry=1|hits=" in signature and filename in signature


def test_entry_multi_flag_keeps_dedicated_card_and_exact_vuln_only(monkeypatch):
    graph = {
        "nodes": [{"type": "service", "title": "Server TrustDesk/2.1", "verified": True}],
        "stats": {"flag_count": 3},
    }
    monkeypatch.setattr(K, "build", lambda *args, **kwargs: ("", [
        {"kind": "card", "term": "文件上传 绕过", "title": "泛上传卡",
         "path": "playbooks/cards/CD-999-upload.md"},
        {"kind": "card", "term": "multi_host mip_n_1", "title": "CD-220 MIP 独立卡",
         "path": _path(CASES[1][1])},
        {"kind": "vuln", "term": "trustdesk 2.1", "title": "CVE-TEST exact TrustDesk",
         "path": "tools/cve.py"},
        {"kind": "vuln", "term": "trustdesk", "title": "CVE-GENERIC unversioned TrustDesk",
         "path": "tools/cve.py"},
    ]))
    reason, _ = R.entry_research_trigger(graph)
    assert "CD-220" in reason and "CVE-TEST exact" in reason
    assert "泛上传卡" not in reason and "CVE-GENERIC" not in reason


def test_entry_multi_flag_rejects_generic_card_and_unversioned_vuln(monkeypatch):
    graph = {
        "nodes": [{"type": "service", "title": "Server TrustDesk/2.1", "verified": True}],
        "stats": {"flag_count": 3},
    }
    monkeypatch.setattr(K, "build", lambda *args, **kwargs: ("", [
        {"kind": "card", "term": "文件上传 绕过", "title": "泛上传卡",
         "path": "playbooks/cards/CD-999-upload.md"},
        {"kind": "vuln", "term": "trustdesk", "title": "CVE-GENERIC unversioned TrustDesk",
         "path": "tools/cve.py"},
    ]))
    assert R.entry_research_trigger(graph) == ("", "")
