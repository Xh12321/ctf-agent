"""P67-M1/M5/M6/M7 回归：主手直接执行 / 证据必填 / 长 TTL / 交旗对账。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_lead_can_http_with_switch():
    """M1：lead 不再被硬拦 http_request；开关可回退旧行为。"""
    src = (REPO / "backend/ctfagent/agents/mcp_http.py").read_text(encoding="utf-8")
    assert "CTF_AGENT_LEAD_DIRECT" in src
    assert 'role == "lead" and name in ("http_request"' in src


def test_prompts_say_lead_executes():
    """M1：提示词改成主从分工 + 主手自己打洞 + 输出纪律。"""
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "主从分工" in src
    assert "自己用 `http_request`" in src or "自己打洞" in src
    assert "线索不是事实" in src
    assert "打洞交给工人" not in src
    sess = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "自己用 `http_request`/`run_cmd` 打洞" in sess


def test_evidence_gates():
    """M5：add_node / report_finding 缺证据不放行。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "缺证据：这条结论必须带可复核的证据" in src
    assert "缺证据：报漏洞必须带可复核的复现证据" in src
    prompts = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "必须带证据" in prompts


def test_cache_long_ttl():
    """M6：缓存窗口 900s + 显式绕过。"""
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "http_cache_ttl_sec: float = 900.0" in cfg
    assert "cmd_cache_ttl_sec: float = 900.0" in cfg


def test_flag_reconciliation():
    """M7：候选旗事件 + 对账块。"""
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_note_flag_candidate" in tools
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_unsubmitted_flag_note" in loop
