"""P68：旗闸门 / 证据锚 / 重复命令提醒 / 并发统一为 3。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_flag_gate_wired():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_flag_appears_in_output" in src
    assert "没有出现在任何工具输出里" in src


def test_evidence_anchor_wired():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_evidence_anchored" in src
    assert "unverified" in src


def test_repeat_note_wired():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_repeat_command_note" in src
    assert "重复提醒" in src


def test_unified_slots():
    cfg = (REPO / "backend/ctfagent/config.py").read_text(encoding="utf-8")
    assert "benchmark_total_slots: int = 3" in cfg
    assert "benchmark_scene_slots: int = 3" in cfg
    assert "benchmark_attach_slots: int = 3" in cfg
    bm = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "total_cap" in bm


def test_output_blob_and_anchor():
    from backend.ctfagent.agents import tools as T

    class Ctx:
        project_id = "p_x"
        workspace_dir = "/tmp"

    # 没有输出 → 锚不上
    import asyncio

    assert asyncio.run(T._evidence_anchored(Ctx(), "some evidence text")) is False
    assert asyncio.run(T._flag_appears_in_output(Ctx(), "flag{abc}")) is False
