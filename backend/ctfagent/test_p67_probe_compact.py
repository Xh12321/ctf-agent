"""P67-F3/F4 回归：payload_probe / 会话压缩。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_payload_probe_tool_present():
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"payload_probe"' in tools
    assert "payload_probe_max" in (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")


def test_session_rotation_config():
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "session_max_rounds: int = 10" in cfg
    sess = (REPO / "backend/ctfagent/agents/session.py").read_text(encoding="utf-8")
    assert "prompt_rounds" in sess
    assert "[压缩]" in sess
    rt = (REPO / "backend/ctfagent/agents/pi_runtime.py").read_text(encoding="utf-8")
    assert "prompt_rounds" in rt


def test_payload_diff_module():
    from backend.ctfagent.payload_diff import diff_summary, fmt_table, verdict

    d = diff_summary("hello world alpha", "hello world bravo")
    assert d["changed"] is True
    assert "bravo" in d["tokens_added"]
    assert "alpha" in d["tokens_removed"]
    rows = [{"label": "p1", "diff": d}]
    assert "p1" in fmt_table(rows)
    assert verdict(d)
