"""P67-M3 同题第二角度回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_second_angle_roles_are_orthogonal():
    from backend.ctfagent.agents.prompts import second_angle_roles

    assert second_angle_roles(["web-exploit", "recon"]) == ["src-hunt"]
    assert second_angle_roles(["reverse"]) == ["protocol-model"]
    assert second_angle_roles([]) == ["recon"]
    # web-exploit + src-hunt 已有 → 退到 recon（若也没有则空）
    assert second_angle_roles(["web-exploit", "src-hunt"]) == ["recon"]
    assert second_angle_roles(["web-exploit", "src-hunt", "recon"]) == []


def test_second_angle_wiring():
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "second_angle_roles" in loop
    assert "_second_angle_used" in loop
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "second_angle_stall_turns" in cfg
    assert "second_angle_max" in cfg
