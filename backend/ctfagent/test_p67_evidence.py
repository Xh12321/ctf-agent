"""P67-M5/M6/M7 回归：证据必填 / 长 TTL 缓存 / 交旗对账。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_add_node_requires_evidence():
    """M5：vuln/danger/credential/foothold 没证据不进图。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "缺证据：这条结论必须带可复核的证据" in src
    assert "缺证据：报漏洞必须带可复核的复现证据" in src
    assert '"evidence"' in src


def test_cache_ttl_long():
    """M6：命令/HTTP 缓存窗口从 60/90s 提到 900s，且可显式绕过。"""
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "http_cache_ttl_sec: float = 900.0" in cfg
    assert "cmd_cache_ttl_sec" in cfg
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "--refresh" in tools
    assert "get_stale" in tools


def test_flag_candidate_and_reconciliation():
    """M7：候选旗落 events；回合指令里出现交旗对账块。"""
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_note_flag_candidate" in tools
    assert "flag_candidate" in tools
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_unsubmitted_flag_note" in loop
    assert "交旗对账" in loop


def test_cmdcache_get_stale():
    from backend.ctfagent.agents.cmdcache import CmdCache

    c = CmdCache()
    c.put("k", {"text": "hello"})
    assert c.get("k", ttl=900) is not None
    assert c.get_stale("k") == {"text": "hello"}
    assert c.get_stale("missing") is None
