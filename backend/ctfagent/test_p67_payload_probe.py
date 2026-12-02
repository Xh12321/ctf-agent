"""P67-F3 响应差异比较回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_identical_response():
    from backend.ctfagent.payload_diff import diff_summary, verdict

    d = diff_summary("<html>hello</html>", "<html>hello</html>", status_a=200, status_b=200)
    assert d["identical"] is True
    assert d["changed"] is False
    assert "未生效" in verdict(d)


def test_reflected_payload_detected():
    from backend.ctfagent.payload_diff import diff_summary, verdict

    base = "<html>search: </html>"
    hit = "<html>search: <script>alert(1)</script></html>"
    d = diff_summary(base, hit, status_a=200, status_b=200)
    assert d["changed"] is True
    assert d["reflected"] is True
    assert any("script" in x for x in d["signals_new"])
    assert "回显" in verdict(d)


def test_status_change_detected():
    from backend.ctfagent.payload_diff import diff_summary

    d = diff_summary("a", "b", status_a=404, status_b=200)
    assert d["status_changed"] is True
    assert d["changed"] is True


def test_token_delta():
    from backend.ctfagent.payload_diff import diff_summary

    d = diff_summary("token abc", "token abc def")
    assert "def" in d["tokens_added"]


def test_tool_registered():
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"payload_probe"' in tools
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "payload_probe_max" in cfg
