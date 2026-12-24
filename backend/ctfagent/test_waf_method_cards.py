"""三张 WAF 专用方法卡的精确发现、内容边界与 research entry 回归。"""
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
        "waf owasp logic sqli",
        "CD-226-owasp-waf-logic-sqli.md",
        "OWASP ModSecurity CRS WAF protects /api/users numeric SQLi; "
        "login search return real output behind Apache/Nginx HTTPS",
        "OWASP /api/users numeric SQLi with login search output",
    ),
    (
        "waf coraza sensitive api",
        "CD-227-coraza-waf-sensitive-api.md",
        "Coraza WAF frontend exposes /api/flags unauthenticated sensitive API",
        "Coraza /api/flags needs frontend and control response proof",
    ),
    (
        "waf naxsi sensitive api",
        "CD-228-naxsi-waf-sensitive-api.md",
        "Naxsi WAF frontend exposes /api/flags unauthenticated sensitive API",
        "Naxsi sensitive API at /api/flags needs frontend control response",
    ),
)


def _path(filename: str) -> str:
    return "playbooks/cards/" + filename


@pytest.mark.parametrize("term,filename,description,scenario", CASES)
def test_waf_cards_are_discoverable_by_exact_product_engine_and_scenario(
    term, filename, description, scenario
):
    assert term in K.WAF_CARD_TERMS
    assert term in K.WAF_TECH_MAP.values()
    assert term in K.techs_of(description)
    assert term in K.techs_of(scenario)
    for text in (description, scenario):
        _, items = K.build(
            {"config": {"description": text}}, None,
            seen=set(), limit_cards=1, limit_vuln=0,
        )
        assert [item["path"] for item in items] == [_path(filename)]
    direct = K.pick_cards([term], limit=1)
    assert direct[0]["path"] == _path(filename)
    assert (REPO / direct[0]["path"]).is_file()


def test_waf_cards_have_required_sections_boundaries_and_no_live_answers():
    for _, filename, _, _ in CASES:
        text = (REPO / _path(filename)).read_text(encoding="utf-8")
        for section in ("applies", "steps", "verification", "blockers", "禁止无效路线"):
            assert section in text, (filename, section)
        for boundary in (
            "应用逻辑 ≠ SQLi 规则绕过", "直连后端 = 环境旁路",
            "请求走私", "编码螺旋", "动态 flag",
        ):
            assert boundary in text, (filename, boundary)
        assert not re.search(r"(?i)(?:flag|ctf)\s*\{", text), filename
        assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text), filename
        assert not re.search(
            r"(?i)\b(?:password|passwd|token|secret|api[_-]?key|username)\s*[:=]\s*\S+",
            text,
        ), filename


def test_owasp_card_covers_numeric_sqli_real_output_stack_https_and_one_variable():
    text = (REPO / _path(CASES[0][1])).read_text(encoding="utf-8")
    for expected in (
        "/api/users", "数值型 SQLi", "login", "search", "真实输出",
        "Apache", "Nginx", "HTTPS", "空白一次一变量",
    ):
        assert expected in text


@pytest.mark.parametrize("case", CASES[1:])
def test_engine_cards_prioritize_sensitive_api_and_frontend_control_proof(case):
    text = (REPO / _path(case[1])).read_text(encoding="utf-8")
    assert "/api/flags" in text
    assert "未鉴权敏感 API" in text
    assert "前端路由" in text and "控制响应" in text
    assert text.index("敏感 API") < text.index("真实 SQLi 参数")


@pytest.mark.parametrize("description", (
    "在线 JavaScript vm2 沙箱，检查隔离执行上下文",
    "Apache HTTP Server with Nginx reverse proxy and ordinary login search",
    "plain /api/users numeric identifier and /api/flags static page",
    "OWASP Top 10 secure coding checklist",
    "generic WAF filtering on an ordinary web service",
))
def test_unrelated_or_generic_web_questions_do_not_hit_waf_dedicated_cards(description):
    _, items = K.build(
        {"config": {"description": description}}, None,
        seen=set(), limit_cards=6, limit_vuln=0,
    )
    paths = {item["path"] for item in items if item["kind"] == "card"}
    assert paths.isdisjoint({_path(case[1]) for case in CASES})


@pytest.mark.parametrize("term,filename,description,_scenario", CASES)
def test_entry_allows_confirmed_high_relevance_waf_fact(term, filename, description, _scenario):
    graph = {"nodes": [{
        "type": "vuln", "key": "confirmed:" + term,
        "title": description, "verified": True,
    }]}
    reason, signature = R.entry_research_trigger(graph, run_count=0, max_runs=2)
    assert reason.startswith("entry:") and filename in reason
    assert "|entry=1|hits=" in signature and filename in signature


@pytest.mark.parametrize("marker", (
    {"verified": False},
    {"verification_status": "pending"},
    {"tags": ["unverified"]},
    {"status": "hypothesis"},
))
def test_entry_rejects_unconfirmed_waf_facts(marker):
    _term, _filename, description, _scenario = CASES[0]
    graph = {"nodes": [{"type": "vuln", "title": description, **marker}]}
    assert R.entry_research_trigger(graph) == ("", "")


def test_entry_rejects_target_only_generic_web_service_and_generic_waf():
    graphs = (
        {"nodes": [{"type": "target", "title": CASES[0][2], "verified": True}]},
        {"nodes": [{
            "type": "service", "title": "host:80",
            "detail": "Server nginx static welcome", "verified": True,
        }]},
        {"nodes": [{
            "type": "service", "title": "generic WAF HTTP service", "verified": True,
        }]},
    )
    for graph in graphs:
        assert R.entry_research_trigger(graph) == ("", "")
