"""P63：附件题角色裁剪 + 错旗去重 回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_attachment_fanout_roles():
    from backend.ctfagent.agents.prompts import attachment_fanout_roles

    got = attachment_fanout_roles(["web-exploit", "recon", "reverse", "protocol-model", "flag-hunt"])
    assert got[0] == "flag-hunt"
    assert set(got) <= {"reverse", "flag-hunt", "src-hunt"}
    assert "web-exploit" not in got and "protocol-model" not in got


def test_attachment_fanout_defaults_to_reverse():
    from backend.ctfagent.agents.prompts import attachment_fanout_roles

    assert attachment_fanout_roles(["web-exploit", "recon"]) == ["reverse"]


def test_loop_uses_attachment_roles():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "attachment_fanout_roles" in src
    assert "no_scene" in src


def test_report_flag_dedupes_rejected_values():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_flag_already_rejected" in src
    assert "不要重复提交同一个值" in src
