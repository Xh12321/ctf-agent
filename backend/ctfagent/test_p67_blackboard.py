"""P67-M2 黑板情报总线回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_blackboard_requires_evidence(tmp_path):
    from backend.ctfagent.blackboard import add_intel

    ws = str(tmp_path)
    bad = add_intel(ws, "有个目录 /admin", evidence="")
    assert bad["ok"] is False
    assert "证据" in bad["error"]
    ok = add_intel(ws, "目录 /admin 存在", evidence="ffuf -u http://x -w -> 200 /admin", source="recon")
    assert ok["ok"] is True
    assert ok["total"] == 1


def test_blackboard_brief_and_since(tmp_path):
    from backend.ctfagent.blackboard import add_intel, brief, last_ts, list_intel

    ws = str(tmp_path)
    add_intel(ws, "端口 8080 开放", evidence="nmap -sV 10.0.0.1:8080 -> open", source="recon")
    add_intel(ws, "疑似 SSTI", evidence="{{7*7}} -> 49", source="web-exploit", confidence="hypothesis")
    items = list_intel(ws)
    assert len(items) == 2
    text = brief(ws)
    assert "黑板情报" in text
    assert "线索" in text
    # since 过滤
    assert brief(ws, since_ts=last_ts(ws)) == ""


def test_blackboard_dedupe(tmp_path):
    from backend.ctfagent.blackboard import add_intel, list_intel

    ws = str(tmp_path)
    add_intel(ws, "同一结论", evidence="cmd -> out 1234")
    add_intel(ws, "同一结论", evidence="cmd2 -> out 5678")
    items = list_intel(ws)
    assert len(items) == 1
    assert "5678" in items[0]["evidence"]


def test_tools_registered():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"intel_share"' in src
    assert '"intel_read"' in src
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_blackboard_note" in loop
