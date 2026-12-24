"""P92：知识召回必须理解题型、附件与 ASCII 词边界。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import knowledge as K  # noqa: E402


def test_ascii_keyword_requires_token_boundary():
    assert "大模型 提示注入" not in K.techs_of("container available")
    assert "sql 注入" not in K.techs_of("sqlite database")
    assert "大模型 提示注入" in K.techs_of("AI agent endpoint")
    assert "加密 逆向" in K.techs_of("RSA public key")


def test_crypto_category_supplies_crypto_card_without_description_clues():
    _, items = K.build(
        {"config": {"ctf_category": "crypto", "description": "分析附件"}},
        None,
        seen=set(),
    )
    paths = {i["path"] for i in items}
    assert "playbooks/cards/CD-108-rsa-fundamentals.md" in paths
    assert all(i["kind"] == "card" for i in items)


def test_misc_category_and_pcap_attachment_supply_attachment_triage():
    _, items = K.build(
        {"config": {
            "ctf_category": "forensics",
            "description": "分析附件",
            "attachments": ["capture.pcap"],
        }},
        None,
        seen=set(),
    )
    paths = {i["path"] for i in items}
    assert "playbooks/cards/CD-204-attachment-triage.md" in paths
    assert "playbooks/cards/CD-120-offline-git-history.md" not in paths


def test_service_only_observation_still_supplies_service_hint():
    graph = {"nodes": [{"title": "10.0.0.9:22", "detail": "OpenSSH_8.9"}]}
    text, items = K.build(
        {"config": {"description": "普通企业服务"}},
        graph,
        seen=set(),
    )
    assert "按服务选字典" in text
    assert any(i["kind"] == "svc" for i in items)


def test_signature_changes_when_category_or_service_changes():
    base = {"config": {"description": "分析附件"}}
    crypto = {"config": {"description": "分析附件", "ctf_category": "crypto"}}
    ssh = {"nodes": [{"title": "10.0.0.9:22", "detail": "OpenSSH"}]}
    assert K.signature(base, None) != K.signature(crypto, None)
    assert K.signature(base, None) != K.signature(base, ssh)


def test_protocol_model_knowledge_domain_follows_category(monkeypatch):
    from backend.ctfagent.agents import prompts as P

    domains = []
    monkeypatch.setattr(
        P,
        "_capability_block",
        lambda **kwargs: domains.append(kwargs.get("des_domain")) or "",
    )
    P.worker_capability_block("protocol-model", project_cfg={"ctf_category": "crypto"})
    P.worker_capability_block("protocol-model", project_cfg={"ctf_category": "misc"})
    P.worker_capability_block("protocol-model", project_cfg={})
    assert domains == ["crypto", "misc", "pwn"]


def test_attachment_roles_follow_explicit_category_and_keep_legacy_fallback():
    from backend.ctfagent.agents.prompts import attachment_fanout_roles

    generic = ["web-exploit", "recon", "reverse", "protocol-model", "flag-hunt"]
    assert set(attachment_fanout_roles(generic)) <= {"reverse", "flag-hunt", "src-hunt"}
    assert attachment_fanout_roles(generic, "crypto") == ["flag-hunt", "protocol-model"]
    assert attachment_fanout_roles(generic, "forensics") == ["flag-hunt", "protocol-model"]
    assert attachment_fanout_roles(generic, "reverse") == [
        "flag-hunt", "reverse", "protocol-model",
    ]
    assert attachment_fanout_roles(["web-exploit", "recon"], "crypto") == ["protocol-model"]
